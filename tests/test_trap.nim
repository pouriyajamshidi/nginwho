## Tests the trap: which bad path maps to which target, and that hits are saved
## and can be reported on

import std/[unittest, asyncdispatch, os]
from std/asyncnet import newAsyncSocket, connect, send, recv, recvLine, close
from std/net import Port
from std/strutils import split, splitLines, contains, startsWith, repeat, join, parseInt, toHex
from std/sequtils import filterIt
from std/logging import Logger, Level, lvlAll, addHandler, log
from std/options import some, none, isNone, get
import std/tables
from std/posix import tzset
from std/times import epochTime
from db_connector/db_sqlite import DbConn, getRow, getValue, getAllRows, sql

from trap import TrapConfig, Tactic, classify, trap, findAgent, countHit,
    submittedCredentials, loadTemplates
from database import TrapHit, getDbConnection, createTables, insertTrapHit, finishTrapHit,
    getTopTrappedIPs, getTopTraps, getTopTrappedURIs, getTrappedCredentials,
    getTopTrappedBodies, getTopTrappedAgents, getTrapTotals

# not UTC, so saving the local time of a hit shows. written out so it works without tzdata
putEnv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
tzset()


suite "classify":
  test "the paths from the offender list land in the right target":
    check $classify("/.env") == "env"
    check $classify("/api/.env") == "env"
    check $classify("/.env.production") == "env"
    check $classify("/.git/config") == "git"
    check $classify("/wp-login.php") == "wordpress"
    check $classify("//wp-includes/wlwmanifest.xml") == "wordpress"
    check $classify("/.aws/credentials") == "creds"
    check $classify("/.ssh/id_rsa") == "creds"
    check $classify("/backup.sql") == "backup"
    check $classify("/db.sql.gz") == "backup"
    check $classify("/config.json") == "config"
    check $classify("/phpinfo.php") == "php"
    check $classify("/actuator/env") == "api"
    check $classify("/api/v1/users") == "api"
    check $classify("/.well-known/gecko-litespeed.php") == "php"

  test "real clients asking for .well-known files are not trapped":
    check $classify("/.well-known/traffic-advice") == "none"
    check $classify("/.well-known/security.txt") == "none"
    check $classify("/.well-known/assetlinks.json") == "none"

  test "admin and login pages beat the plain php trap, so we can harvest logins":
    check $classify("/administrator/index.php") == "admin"
    check $classify("/phpmyadmin/") == "admin"
    check $classify("/login") == "admin"

  test "path traversal and shells are their own target":
    check $classify("/../../etc/passwd") == "rce"
    check $classify("/cgi-bin/test.cgi") == "rce"
    check $classify("/getcmd") == "rce"
    check $classify("/cmd") == "rce"
    check $classify("/cmd.php") == "rce"
    check $classify("/debug/pprof/cmdline") == "rce"
    check $classify("/api/v2/cmdb/system/admin") == "rce"
    check $classify("/deploy.sh") == "rce"
    check $classify("/..%5c..%5cwindows/win.ini") == "rce"
    check $classify("/..\\..\\windows/win.ini") == "rce"
    check $classify("/..;/manager/html") == "rce"
    check $classify("/static/..") == "rce"

  test "the paths that used to fall through are trapped now":
    check $classify("/error.log") == "backup"
    check $classify("/storage/logs/laravel.log") == "backup"
    check $classify("/aws.json") == "creds"
    check $classify("/rclone.conf") == "creds"
    check $classify("/service_account.json") == "creds"
    check $classify("/console") == "admin"
    check $classify("/reset-password") == "admin"
    check $classify("/health") == "api"
    check $classify("/server-info") == "api"
    check $classify("/.DS_Store") == "config"

  test "the probes seen in trap_hits that got a plain 404 are trapped":
    check $classify("/php-cgi/php-cgi.exe") == "rce"
    check $classify("/posts/php-cgi.exe") == "rce"
    check $classify("/functionRouter") == "rce"
    check $classify("/Telerik.Web.UI.WebResource.axd") == "api"
    check $classify("/trace.axd") == "api"
    check $classify("/v2/_catalog") == "api"
    check $classify("/ecp/Current/exporttool/") == "admin"
    check $classify("/zabbix/") == "admin"
    check $classify("/.amplifyrc") == "config"
    check $classify("/sugar_version.json") == "config"

  test "the probes from the access log that got a plain 404 in October are trapped":
    check $classify("/env.json") == "env"
    check $classify("/__ENV.js") == "env"
    check $classify("/.dev.vars") == "env"
    check $classify("/wp") == "wordpress"
    check $classify("/readme.html") == "wordpress"
    check $classify("/anthropic.json") == "creds"
    check $classify("/.vault-token") == "creds"
    check $classify("/.pgpass") == "creds"
    check $classify("/.htpasswd") == "creds"
    check $classify("/etc/boto.cfg") == "creds"
    check $classify("/error_log") == "backup"
    check $classify("/proc/self/cgroup") == "rce"
    check $classify("/etc/postfix/main.cf") == "rce"
    check $classify("/logon/LogonPoint/index.html") == "admin"
    check $classify("/php_info") == "php"
    check $classify("/.debugbar") == "php"
    check $classify("/media/system/js/core.js") == "php"
    check $classify("/database.yml") == "config"
    check $classify("/nginx.conf") == "config"
    check $classify("/WEB-INF/web.xml") == "config"
    check $classify("/v1.40/containers/json") == "api"
    check $classify("/v2/keys/") == "api"
    check $classify("/_next/rsc") == "api"
    check $classify("/rds-data/ExecuteStatement") == "api"

  test "the probes that got a plain 404 in late October are trapped":
    check $classify("/horizon") == "admin"
    check $classify("/pulse") == "admin"
    check $classify("/sidekiq") == "admin"
    check $classify("/pma") == "admin"
    check $classify("/Gemfile.lock") == "config"
    check $classify("/yarn.lock") == "config"
    check $classify("/go.sum") == "config"
    check $classify("/requirements.txt") == "config"
    check $classify("/pnpm-workspace.yaml") == "config"
    check $classify("/turbo.json") == "config"
    check $classify("/postman_collection.json") == "config"
    check $classify("/node_modules/.package-lock.json") == "config"
    check $classify("/static/js/main.js.map") == "config"
    check $classify("/pages/index.astro.mjs.map") == "config"
    check $classify("/s/x/_/;/META-INF/maven/com.atlassian.jira/jira-webapp-dist/pom.properties") ==
        "config"
    check $classify("/prod.auto.tfvars") == "creds"
    check $classify("/website.db") == "backup"
    check $classify("/export.dmp") == "backup"
    check $classify("/v1/models") == "api"
    check $classify("/rest/workflows") == "api"
    check $classify("/elmah") == "api"
    check $classify("/cf_scripts/scripts/ajax/ckeditor/ckeditor.js") == "api"
    check $classify("/_payload.json") == "api"

  test "a file on the server asked for in the query is trapped":
    check $classify("/__vite_rsc_findSourceMapURL", "?filename=file:///root/.ssh/id_rsa") == "rce"
    check $classify("/view", "?page=..%2F..%2Fetc%2Fpasswd") == "rce"
    check $classify("/posts/hello", "?utm_source=newsletter") == "none"

  test "the query probes seen on real pages, which got a plain 200, are trapped":
    check $classify("/", "?rest_route=/age-gate/v3/check&age_gate[lang]=../../wp-config") == "rce"
    check $classify("/", "?rest_route=/gravitysmtp/v1/tests/mock-data") == "wordpress"
    check $classify("/", "?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F") == "rce"
    check $classify("/", "?target=http%3A%2F%2Fmetadata.google.internal%2FcomputeMetadata") == "rce"
    check $classify("/", "?s=%22%3E%3Cscript%3Ealert(1)%3C/script%3E") == "rce"
    check $classify("/", "?unix:AAAAAAAAAAAA") == "rce"
    check $classify("/fonts/", "?phpinfo=-1") == "php"
    check $classify("/posts/hello/", "?_hsenc=p2ANqtz-abc&utm_medium=email") == "none"
    check $classify("/posts/hello/", "?ref=example.com") == "none"

  test "the query of a .php file says what they wanted, when it probes":
    check $classify("/index.php", "?rest_route=/wp/v2/users&_fields=slug") == "wordpress"
    check $classify("/index.php", "?rest_route=%2Fwp%2Fv2%2Fusers") == "wordpress"
    check $classify("/index.php", "?-d+auto_prepend_file%3dphp://input") == "rce"
    check $classify("/index.php", "?option=com_jce") == "php"
    check $classify("/index.php") == "php"

  test "innocent paths are not trapped":
    check $classify("/") == "none"
    check $classify("/posts/hello") == "none"
    check $classify("/index.xml") == "none"

  test "common words inside a longer name are not trapped, so a broken link to a post is not":
    check $classify("/posts/env_var_in_docker_file/&") == "none"
    check $classify("/posts/tcpdump_interface_name/") == "none"
    check $classify("/tags/docker/") == "none"
    check $classify("/posts/token_bucket/") == "none"
    check $classify("/posts/dev-environment/") == "none"
    check $classify("/posts/evaluating_shells/") == "none"
    check $classify("/posts/securely-backing-up/") == "none"

  test "the same common words are trapped as the name of a file or folder":
    check $classify("/Dockerfile") == "config"
    check $classify("/docker-compose.prod.yml") == "config"
    check $classify("/.dockerenv") == "config"
    check $classify("/dump") == "backup"
    check $classify("/postgres.dump") == "backup"
    check $classify("/backup/") == "backup"
    check $classify("/tokens") == "creds"
    check $classify("/config/secrets.yml") == "creds"
    check $classify("/.streamlit/secrets.toml") == "creds"
    check $classify("/shell.php") == "rce"
    check $classify("/account/login") == "admin"
    check $classify("/panel") == "admin"
    check $classify("/.environment") == "env"

  test "search engines asking for a sitemap are not trapped":
    check $classify("/sitemap.xml.gz") == "none"
    check $classify("/sitemap_index.xml") == "none"

  test "a link that lost its https:// and points to a Go project's /cmd/ is not trapped":
    check $classify("/posts/x/pkg.go.dev/github.com/cilium/ebpf@v0.10.0/cmd/bpf2go/") == "none"


suite "submittedCredentials":
  test "a login form":
    check submittedCredentials("log=admin&pwd=hunter%212&wp-submit=Log+In") == "tried admin:hunter!2"
    check submittedCredentials("<?php system('id'); ?>") == ""

  test "a name alone is not a login, an empty password is":
    check submittedCredentials("username=admin") == ""
    check submittedCredentials("log=admin&pwd=") == "tried admin:"
    check submittedCredentials("log=&pwd=") == ""

  test "an XML-RPC login, alone or many in a system.multicall":
    check submittedCredentials("""<?xml version="1.0"?><methodCall>
<methodName>wp.getUsersBlogs</methodName><params>
<param><value><string>admin</string></value></param>
<param><value><string>hunter2</string></value></param>
</params></methodCall>""") == "tried admin:hunter2"

    check submittedCredentials("""<?xml version="1.0"?><methodCall>
<methodName>system.multicall</methodName><params><param><value><array><data>
<value><struct>
<member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>
<member><name>params</name><value><array><data>
<value><string>admin</string></value><value><string>123456</string></value>
</data></array></value></member>
</struct></value>
<value><struct>
<member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>
<member><name>params</name><value><array><data>
<value><string>admin</string></value><value><string>password</string></value>
</data></array></value></member>
</struct></value>
</data></array></value></param></params></methodCall>""") == "tried admin:123456, admin:password"

  test "other XML-RPC calls have no credentials":
    check submittedCredentials("""<?xml version="1.0"?><methodCall>
<methodName>pingback.ping</methodName><params>
<param><value><string>http://a.example/</string></value></param>
<param><value><string>http://b.example/</string></value></param>
</params></methodCall>""") == ""


suite "countHit":
  test "an IPv6 user is counted by their /64":
    check countHit("2001:db8:1:1::1") == 1
    check countHit("2001:db8:1:1::2") == 2
    check countHit("2001:db8:1:1:ffff:ffff:ffff:ffff") == 3
    check countHit("2001:db8:1:2::1") == 1

  test "IPv4 is counted by the full address":
    check countHit("192.0.2.1") == 1
    check countHit("192.0.2.1") == 2
    check countHit("192.0.2.2") == 1

  test "IPv4 written as IPv6 is the same IPv4 address":
    check countHit("::ffff:192.0.2.10") == 1
    check countHit("::ffff:192.0.2.11") == 1
    check countHit("192.0.2.10") == 2
    check countHit("::FFFF:192.0.2.10") == 3
    check countHit("::ffff:c000:20a") == 4
    # not IPv4, only looks like it
    check countHit("::ffff:1:c000:20a") == 1


proc newDb(): DbConn =
  result = getDbConnection(":memory:")
  createTables(result)


suite "trap hits":
  test "a hit is saved at once and filled in when the trap ends":
    let db = newDb()
    let id = db.insertTrapHit(TrapHit(
      date: "2026-09-22 10:00:00", remoteIP: "45.9.1.10", httpMethod: "GET",
      requestURI: "/.env", userAgent: "curl/8", trap: "env", tactic: "drip"))
    check id > 0

    # before it ends, the row exists with nothing sent yet
    check getTrapTotals(db).hits == 1
    check getTrapTotals(db).bytes == 0

    db.finishTrapHit(id, 840, 120, "AKIAEXAMPLE")
    let totals = getTrapTotals(db)
    check totals.hits == 1
    check totals.bytes == 840
    check totals.seconds == 120

  test "a zero byte in what a bot sent does not lose the hit":
    let db = newDb()
    # the start of a gzip body, it has a zero byte as its fourth
    let body = "\x1f\x8b\x08\x00rest"
    let id = db.insertTrapHit(TrapHit(
      date: "2026-12-14 19:58:17", remoteIP: "9.9.9.9", httpMethod: "POST",
      requestURI: "/", userAgent: "bot", trap: "post", tactic: "endless", body: body))
    check id > 0
    # a login with a %00 in it
    db.finishTrapHit(id, 280, 10, "tried admin\x00:hunter2")

    # as hex, because db_sqlite stops reading a text at its first zero byte
    let row = db.getRow(sql"SELECT hex(body), bytes_sent, seconds, hex(detail) FROM trap_hits")
    check row == @[body.toHex, "280", "10", "tried admin\x00:hunter2".toHex]

  test "the reports group and count the hits":
    let db = newDb()
    for i in 1 .. 3:
      let id = db.insertTrapHit(TrapHit(
        date: "2026-09-22 10:00:00", remoteIP: "45.9.1.10", httpMethod: "GET",
        requestURI: "/.env", userAgent: "x", trap: "env", tactic: "drip"))
      db.finishTrapHit(id, 100, 10, "")
    let id = db.insertTrapHit(TrapHit(
      date: "2026-09-22 10:00:00", remoteIP: "203.0.113.5", httpMethod: "GET",
      requestURI: "/.git/config", userAgent: "x", trap: "git", tactic: "drip"))
    db.finishTrapHit(id, 50, 5, "")

    let ips = getTopTrappedIPs(db, 10)
    check ips.len == 2
    check ips[0][0] == "45.9.1.10" # the busiest first
    check ips[0][1] == "30"        # seconds, report.nim makes them readable
    check ips[0][^1] == "3"        # last column is the hit count

    let uris = getTopTrappedURIs(db, 10)
    check uris[0][0] == "/.env"
    check uris[0][^1] == "3"

    let traps = getTopTraps(db, 10)
    check traps[0][0] == "env"
    check traps[0][2] == "30"

  test "credentials typed into the fake login are reported":
    let db = newDb()
    let id = db.insertTrapHit(TrapHit(
      date: "2026-09-22 10:00:00", remoteIP: "66.66.66.66", httpMethod: "POST",
      requestURI: "/wp-login.php", userAgent: "x", trap: "wordpress", tactic: "login"))
    db.finishTrapHit(id, 1300, 25, "tried admin:hunter2")

    let creds = getTrappedCredentials(db, 10)
    check creds.len == 1
    check creds[0][0] == "66.66.66.66"
    check creds[0][1] == "tried admin:hunter2"

    # a drip hit saves a canary, not credentials, so it is left out
    let id2 = db.insertTrapHit(TrapHit(
      date: "2026-09-22 10:00:00", remoteIP: "1.1.1.1", httpMethod: "GET",
      requestURI: "/.env", userAgent: "x", trap: "env", tactic: "drip"))
    db.finishTrapHit(id2, 10, 1, "AKIAEXAMPLE")
    check getTrappedCredentials(db, 10).len == 1

  test "a bot that changes its user agent shows, and so do the IPs behind a user agent":
    let db = newDb()
    for (ip, agent) in [("1.1.1.1", "GPTBot"), ("1.1.1.1", "Googlebot"),
        ("1.1.1.1", "Googlebot"), ("2.2.2.2", "Googlebot")]:
      let id = db.insertTrapHit(TrapHit(date: "2026-09-22 10:00:00", remoteIP: ip,
        httpMethod: "GET", requestURI: "/.env", userAgent: agent, trap: "env", tactic: "drip"))
      db.finishTrapHit(id, 10, 5, "")
    check getTopTrappedIPs(db, 10) == @[@["1.1.1.1", "15", "2", "3"], @["2.2.2.2", "5", "1", "1"]]
    check getTopTrappedAgents(db, 10) == @[@["Googlebot", "2", "3"], @["GPTBot", "1", "1"]]

  test "what bots sent is reported, without the logins and the empty ones":
    let db = newDb()
    let start = "<?php " & "a".repeat(94)
    for (uri, body, detail) in [
      # the same start with a random end is the same thing
      ("/a.php", start & "1", ""),
      ("/a.php", start & "2", ""),
      ("/graphql", "{}", "AKIAEXAMPLE"),
      ("/wp-login.php", "log=admin&pwd=hunter2", "tried admin:hunter2"),
      ("/.env", "", ""),
    ]:
      let id = db.insertTrapHit(TrapHit(date: "2026-09-22 10:00:00", remoteIP: "1.1.1.1",
        httpMethod: "POST", requestURI: uri, userAgent: "x", trap: "x", tactic: "drip", body: body))
      db.finishTrapHit(id, 10, 1, detail)
    check getTopTrappedBodies(db, 10) == @[@[start, "/a.php", "2"], @["{}", "/graphql", "1"]]


# live traps in this process, talked to over a real socket
let tempDir = getTempDir() / "nginwho_test_trap"
removeDir(tempDir)
createDir(tempDir)


proc startTrap(port, dripMs: int): string =
  ## Runs a trap and returns the path of its database
  result = tempDir / ("trap_" & $port & ".db")
  asyncCheck trap(TrapConfig(enabled: true, port: port, maxConnections: 10,
      maxSeconds: 60, dripMinMs: dripMs, dripMaxMs: dripMs, bombs: true, bombAfter: 100), result)


const
  slowPort = 18090 # a full fake .env takes over 15 seconds here
  fastPort = 18091
  bombPort = 18092
let
  slowDb = startTrap(slowPort, 20)
  fastDb = startTrap(fastPort, 0)


proc ask(httpMethod, path, ip: string, port: int, userAgent: string, body = "",
    acceptEncoding = ""): string =
  ## Asks a trap for a path as `ip` and returns the whole response once the trap is done
  proc run(): Future[string] {.async.} =
    let socket = newAsyncSocket()
    defer: socket.close()
    await socket.connect("127.0.0.1", Port(port))
    var request = httpMethod & " " & path & " HTTP/1.1\r\nHost: x\r\nX-Real-IP: " & ip &
        "\r\nUser-Agent: " & userAgent & "\r\n"
    if body != "":
      request.add("Content-Length: " & $body.len & "\r\n")
    if acceptEncoding != "":
      request.add("Accept-Encoding: " & acceptEncoding & "\r\n")
    await socket.send(request & "\r\n" & body)
    while true:
      let data = await socket.recv(4096)
      if data == "":
        break
      result.add(data)
  return waitFor(run())


proc get(path, ip: string, port = fastPort, userAgent = "curl", acceptEncoding = ""): string =
  ## The body a trap sends for a path
  return ask("GET", path, ip, port, userAgent, acceptEncoding = acceptEncoding).split(
      "\r\n\r\n", maxsplit = 1)[1]


proc head(path, ip: string): string =
  ## The response head a trap sends for a path, to a client that takes gzip
  return ask("HEAD", path, ip, fastPort, "curl", acceptEncoding = "gzip")


proc lastCanary(): string =
  ## The trap closes the connection after saving the hit, so it is there by now
  getDbConnection(fastDb).getValue(sql"SELECT detail FROM trap_hits ORDER BY id DESC LIMIT 1")


type LogLines = ref object of Logger
  ## Keeps what was logged, to check the lines the dashboard looks for
  lines: seq[string]

method log(logger: LogLines, level: Level, args: varargs[string, `$`]) =
  logger.lines.add(args.join)

let logged = LogLines(levelThreshold: lvlAll)
addHandler(logged)


proc loggedWith(text: string): seq[string] =
  logged.lines.filterIt(text in it)


# before the other live traps, since the counts of the day are shared by every trap in the process
suite "daily limits":
  test "past max_saved_hits_a_day, hits are trapped but not saved, and that is logged once":
    const limitPort = 18098
    let limitDb = tempDir / "trap_limit.db"
    asyncCheck trap(TrapConfig(enabled: true, port: limitPort, maxConnections: 10,
        maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0, bombs: true, bombAfter: 100,
        maxSavedHitsADay: 2), limitDb)
    waitFor sleepAsync(200)

    for ip in ["120.0.0.1", "120.0.0.2", "120.0.0.3", "120.0.0.4"]:
      check get("/.env", ip, limitPort).contains("AKIA")
    check getDbConnection(limitDb).getValue(sql"SELECT COUNT(*) FROM trap_hits") == "2"
    check loggedWith("Stopped saving trap hits for today, 2 were saved").len == 1

  test "past 1000 hits from one IP in a day, its hits are trapped but not saved, and that is logged once":
    const ipLimitPort = 18102
    let ipLimitDb = tempDir / "trap_ip_limit.db"
    asyncCheck trap(TrapConfig(enabled: true, port: ipLimitPort, maxConnections: 10,
        maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0, bombs: true, bombAfter: 2000), ipLimitDb)
    waitFor sleepAsync(200)

    # a HEAD counts like any other hit but gets no page, so 1002 of them are quick
    for _ in 1 .. 1002:
      discard ask("HEAD", "/.git/", "121.0.0.1", ipLimitPort, "curl")
    check getDbConnection(ipLimitDb).getValue(sql"SELECT COUNT(*) FROM trap_hits") == "1000"
    check loggedWith("Stopped saving trap hits from 121.0.0.1 for today, it passed 1000").len == 1

  test "past max_bombs_a_day, a bot gets an endless body instead of a bomb":
    const bombLimitPort = 18099
    let bombLimitDb = tempDir / "trap_bomb_limit.db"
    # max_seconds ends the endless body, and bomb_after 0 bombs every hit
    asyncCheck trap(TrapConfig(enabled: true, port: bombLimitPort, maxConnections: 10,
        maxSeconds: 1, dripMinMs: 10, dripMaxMs: 10, bombs: true, bombAfter: 0,
        maxBombsADay: 1), bombLimitDb)
    waitFor sleepAsync(200)

    # a HEAD sends no bomb, so it does not use one up
    discard ask("HEAD", "/.env", "130.0.0.1", bombLimitPort, "curl", acceptEncoding = "gzip")
    for ip in ["130.0.0.2", "130.0.0.3"]:
      discard get("/.env", ip, bombLimitPort, acceptEncoding = "gzip")
    let tactics = getDbConnection(bombLimitDb).getAllRows(
        sql"SELECT tactic FROM trap_hits ORDER BY id")
    check tactics == @[@["bomb"], @["bomb"], @["endless"]]


suite "live trap":
  test "a bot that hangs up ends its trap":
    proc hangUpEarly() {.async.} =
      let socket = newAsyncSocket()
      await socket.connect("127.0.0.1", Port(slowPort))
      await socket.send("GET /.env HTTP/1.1\r\nHost: x\r\nX-Real-IP: 45.9.1.10\r\n\r\n")
      discard await socket.recvLine() # the status line, then leave
      socket.close()

    waitFor hangUpEarly()
    waitFor sleepAsync(1000) # a moment for the trap to notice

    let totals = getTrapTotals(getDbConnection(slowDb))
    check totals.hits == 1
    check totals.bytes > 0 # the row is only filled in once the trap has ended
    check totals.bytes < 50

  test "the canary saved is the secret the bot got":
    for path in ["/.env", "/.aws/credentials", "/config.json", "/.ssh/id_rsa"]:
      let body = get(path, "45.9.1.10")
      check lastCanary() != ""
      check lastCanary() in body

    check get("/.git/config", "45.9.1.10").contains(lastCanary())
    check lastCanary().startsWith("ghp_")

  test "no trap can be cached by a CDN":
    # a drip, a maze, a login, an endless body, a bomb download and a miss
    for path in ["/.env", "/.git/objects", "/wp-login.php", "/xmlrpc.php",
        "/backup.tar.gz", "/posts/hello"]:
      check "Cache-Control: no-store" in head(path, "45.9.1.11")

  test "a file without a secret saves no canary":
    discard get("/.git/HEAD", "45.9.1.10")
    check lastCanary() == ""
    discard get("/etc/passwd", "45.9.1.10")
    check lastCanary() == ""

  test "a hit is saved in UTC":
    discard get("/.git/HEAD", "45.9.1.10")
    let date = getDbConnection(fastDb).getValue(sql"SELECT date FROM trap_hits ORDER BY id DESC LIMIT 1")
    check abs(epochTime() - date.parseInt.float) < 60

  test "the body of a POST is saved, and the credentials in it win over the canary":
    discard ask("POST", "/.env", "45.9.1.12", fastPort, "curl", "user=admin&pass=hunter2")
    let db = getDbConnection(fastDb)
    let row = db.getAllRows(sql"SELECT detail, body FROM trap_hits ORDER BY id DESC LIMIT 1")[0]
    check row == @["tried admin:hunter2", "user=admin&pass=hunter2"]

    # a PHP-CGI payload is in the body, and only the first 1 KB is kept
    let payload = "<?php system('id'); ?>" & "x".repeat(2000)
    discard ask("POST", "/php-cgi/php-cgi.exe?-d+auto_prepend_file=php://input", "45.9.1.12",
        fastPort, "curl", payload)
    check db.getValue(sql"SELECT body FROM trap_hits ORDER BY id DESC LIMIT 1") ==
        payload[0 ..< 1024]

  test "control characters and broken UTF-8 in a path are logged as \\xNN, and saved as sent":
    let db = getDbConnection(fastDb)
    for (path, saved, shown) in [
      ("/.env%C2%9B2J", "/.env\xc2\x9b2J", r"/.env\xC2\x9B2J"),
      ("/.env%9B2J", "/.env\x9b2J", r"/.env\x9B2J"),
      ("/.env\x9b2J", "/.env\x9b2J", r"/.env\x9B2J"), # sent without the % form
      # good text stays readable, also when one of its bytes is 0x9c like in the quote
      ("/.env/%E2%80%9C%D0%9B%F0%9F%98%80", "/.env/“Л😀", "/.env/“Л😀"),
    ]:
      logged.lines = @[]
      discard get(path, "45.9.1.14")
      check db.getValue(sql"SELECT request_uri FROM trap_hits ORDER BY id DESC LIMIT 1") == saved
      # the dashboard reads both lines
      check loggedWith("Trapping ") == @["Trapping 45.9.1.14 in the drip for " & shown & " (env)"]
      let held = loggedWith("Trap held ")
      check held.len == 1
      check held[0].contains(" seconds in the drip for " & shown & ", sent ")

  test "the query is in the log lines too, as it can be the only part that says what they wanted":
    logged.lines = @[]
    discard get("/?rest_route=/wp/v2/users/", "45.9.1.16")
    check loggedWith("Trapping ") ==
        @["Trapping 45.9.1.16 in the drip for /?rest_route=/wp/v2/users/ (wordpress)"]
    check loggedWith("Trap held ")[0].contains(" for /?rest_route=/wp/v2/users/, sent ")

  test "a very long path is cut in the log lines, so syslog keeps the name of the trap at the end":
    for (path, shown) in [
      ("/.env/" & "a".repeat(8000), "/.env/" & "a".repeat(1018)),
      # sent as raw bytes, each one takes four characters in the log
      ("/.env/" & "\x9b".repeat(8000), "/.env/" & r"\x9B".repeat(1018)),
      # the path and its query are cut together
      ("/.env?" & "a".repeat(8000), "/.env?" & "a".repeat(1018)),
    ]:
      logged.lines = @[]
      discard get(path, "45.9.1.15")
      check loggedWith("Trapping ") == @["Trapping 45.9.1.15 in the drip for " & shown & " (env)"]
      let held = loggedWith("Trap held ")
      check held.len == 1
      check held[0].contains(" seconds in the drip for " & shown & ", sent ")

  test "a plugin call to admin-ajax.php gets a fake file, other wp-admin pages the login":
    let db = getDbConnection(fastDb)
    discard ask("POST", "/wp-admin/admin-ajax.php", "45.9.1.13", fastPort, "curl",
        "action=recover_exit&tpf=../../wp-config.php")
    check db.getValue(sql"SELECT tactic FROM trap_hits ORDER BY id DESC LIMIT 1") == "drip"
    discard get("/wp-admin/", "45.9.1.13")
    check db.getValue(sql"SELECT tactic FROM trap_hits ORDER BY id DESC LIMIT 1") == "login"

  test "the same bot sees the same key, another bot a different one":
    let key = get("/.ssh/id_rsa", "45.9.1.10")
    check get("/.ssh/id_rsa", "45.9.1.10") == key
    check get("/.ssh/id_rsa", "203.0.113.5") != key

  test "the bomb comes after bomb_after hits, not on it":
    # bomb_after is 2 here, so the first two hits are played with and the third is bombed
    let bombDb = tempDir / ("trap_" & $bombPort & ".db")
    asyncCheck trap(TrapConfig(enabled: true, port: bombPort, maxConnections: 10,
        maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0, bombs: true, bombAfter: 2), bombDb)
    waitFor sleepAsync(200)

    for _ in 1 .. 3:
      discard get("/.env", "70.70.70.70", bombPort, acceptEncoding = "gzip, deflate")
    # a client that does not take gzip gets an endless answer instead
    discard ask("HEAD", "/.env", "70.70.70.70", bombPort, "curl")
    let tactics = getDbConnection(bombDb).getAllRows(
        sql"SELECT tactic FROM trap_hits ORDER BY id")
    check tactics.len == 4
    check tactics[0][0] == "drip"
    check tactics[1][0] == "drip"
    check tactics[2][0] == "bomb"
    check tactics[3][0] == "endless"

  test "listed user agents are trapped whatever they ask for":
    const agentPort = 18094
    let agentDb = tempDir / ("trap_" & $agentPort & ".db")
    asyncCheck trap(TrapConfig(enabled: true, port: agentPort, maxConnections: 10,
        maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0, bombs: true, bombAfter: 100,
        agents: @[("deepseek", some(maze)), ("gptbot", none(Tactic))]), agentDb)
    waitFor sleepAsync(200)

    # a set tactic wins, even over the one the path would get
    discard get("/posts/hello", "80.0.0.1", agentPort, "Mozilla/5.0 (compatible; DeepSeekBot)")
    discard get("/.env", "80.0.0.1", agentPort, "DeepSeekBot")
    # no tactic set: the default, what any bot gets for the path and a drip for a page
    discard get("/posts/hello", "80.0.0.2", agentPort, "GPTBot/1.2")
    discard get("/wp-login.php", "80.0.0.2", agentPort, "GPTBot/1.2")
    # anyone else asking for a normal page is not trapped
    check get("/posts/hello", "80.0.0.3", agentPort, "Mozilla/5.0") == "404 Not Found\n"

    let hits = getDbConnection(agentDb).getAllRows(
        sql"SELECT request_uri, trap, tactic FROM trap_hits ORDER BY id")
    check hits.len == 4
    check hits[0] == @["/posts/hello", "agent", "maze"]
    check hits[1] == @["/.env", "env", "maze"]
    check hits[2] == @["/posts/hello", "agent", "drip"]
    check hits[3] == @["/wp-login.php", "wordpress", "login"]

    # the maze shows the path, a script in it must not run on our site
    let maze = get("/%3Cscript%3Ex%3C/script%3E/", "80.0.0.4", agentPort, "DeepSeekBot")
    check "<script>" notin maze
    check "&lt;script&gt;" in maze

  test "a POST to a normal page gets an endless body, and its body is saved":
    const postPort = 18100
    let postDb = tempDir / ("trap_" & $postPort & ".db")
    # max_seconds ends the endless body
    asyncCheck trap(TrapConfig(enabled: true, port: postPort, maxConnections: 10,
        maxSeconds: 1, dripMinMs: 10, dripMaxMs: 10, bombs: true, bombAfter: 100), postDb)
    waitFor sleepAsync(200)

    discard ask("POST", "/", "140.0.0.1", postPort, "Googlebot", "q=1")
    discard ask("PUT", "/app", "140.0.0.1", postPort, "GPTBot", "x")
    # a GET for the same page is not trapped
    check get("/", "140.0.0.1", postPort) == "404 Not Found\n"

    let hits = getDbConnection(postDb).getAllRows(
        sql"SELECT http_method, request_uri, trap, tactic, body FROM trap_hits ORDER BY id")
    check hits == @[@["POST", "/", "post", "endless", "q=1"],
        @["PUT", "/app", "post", "endless", "x"]]

  test "the endless git body names only a few branches, so a git tool runs out of them":
    const gitPort = 18101
    let gitDb = tempDir / ("trap_" & $gitPort & ".db")
    # max_seconds ends the endless body
    asyncCheck trap(TrapConfig(enabled: true, port: gitPort, maxConnections: 10,
        maxSeconds: 1, dripMinMs: 1, dripMaxMs: 1, bombs: true, bombAfter: 100,
        agents: @[("git-dumper", some(endless))]), gitDb)
    waitFor sleepAsync(200)

    var branches: seq[string]
    for line in get("/.git/packed-refs", "150.0.0.1", gitPort, "git-dumper").splitLines:
      let name = line.split("refs/heads/")[^1]
      if line != "" and name notin branches:
        branches.add(name)
    check branches.len > 1
    check branches.len <= 5

  test "a POST waiting on its body takes a place in the trap":
    const fullPort = 18097
    asyncCheck trap(TrapConfig(enabled: true, port: fullPort, maxConnections: 1,
        maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0, bombs: true, bombAfter: 100),
        tempDir / "trap_full.db")
    waitFor sleepAsync(200)

    # says a body is coming and never sends it, so the trap waits on it
    let waiting = newAsyncSocket()
    waitFor waiting.connect("127.0.0.1", Port(fullPort))
    waitFor waiting.send("POST /wp-login.php HTTP/1.1\r\nHost: x\r\nX-Real-IP: 110.0.0.1\r\n" &
        "Content-Length: 100\r\n\r\n")
    waitFor sleepAsync(200)

    check get("/.env", "110.0.0.2", fullPort) == "404 Not Found\n"
    waiting.close()

  test "user agents are matched anywhere in the header, case ignored":
    let cfg = TrapConfig(agents: @[("deepseek", some(drip)), ("bot", some(bomb))])
    check findAgent("Mozilla/5.0 (DEEPSEEKBOT)", cfg).get.name == "deepseek"
    check findAgent("SomeBot", cfg).get.tactic == some(bomb)
    check findAgent("Mozilla/5.0", cfg).isNone

  test "long values are cut and a flood from one IP stops being saved":
    discard get("/wp-login.php", "90.0.0.1", userAgent = "x".repeat(5000))
    let db = getDbConnection(fastDb)
    check db.getValue(sql"SELECT length(user_agent) FROM trap_hits WHERE remote_ip = '90.0.0.1'") == "1024"
    for _ in 2 .. 1001:
      discard get("/wp-login.php", "90.0.0.1")
    check db.getValue(sql"SELECT COUNT(*) FROM trap_hits WHERE remote_ip = '90.0.0.1'") == "1000"


# last, since the trap keeps its fake files for the whole process and this changes them
suite "user files":
  let filesDir = tempDir / "files"
  createDir(filesDir)
  writeFile(filesDir / "env.txt", "MY_KEY={{AWS_KEY}}\n")
  writeFile(filesDir / "login.html", "")          # empty, so not used
  writeFile(filesDir / ".env", "typo")            # not a name we know
  createSymlink(filesDir / "nowhere", filesDir / "config.json") # can't be read

  test "a file with the name of a built-in one takes its place":
    let user = loadTemplates(filesDir)
    let builtin = loadTemplates("")
    check user["env.txt"] == "MY_KEY={{AWS_KEY}}\n"
    check user["passwd.txt"] == builtin["passwd.txt"]

  test "a missing folder, an empty or unreadable file and an unknown name keep the built-in files":
    let builtin = loadTemplates("")
    check loadTemplates(tempDir / "missing") == builtin
    let user = loadTemplates(filesDir)
    check user["login.html"] == builtin["login.html"]
    check user["config.json"] == builtin["config.json"]
    check not user.hasKey(".env")

  test "the trap sends the user file with its placeholders filled":
    const filesPort = 18095
    asyncCheck trap(TrapConfig(enabled: true, port: filesPort, maxConnections: 10,
        maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0, bombs: true, bombAfter: 100,
        files: filesDir), tempDir / "trap_files.db")
    waitFor sleepAsync(200)

    let body = get("/.env", "100.0.0.1", filesPort)
    check body.startsWith("MY_KEY=AKIA")
    check "{{" notin body

  test "a user file without the secret saves no canary":
    writeFile(filesDir / "credentials.txt", "nothing to see\n")
    const noSecretPort = 18096
    asyncCheck trap(TrapConfig(enabled: true, port: noSecretPort, maxConnections: 10,
        maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0, bombs: true, bombAfter: 100,
        files: filesDir), tempDir / "trap_no_secret.db")
    waitFor sleepAsync(200)

    check get("/.aws/credentials", "100.0.0.2", noSecretPort) == "nothing to see\n"
    check getDbConnection(tempDir / "trap_no_secret.db").getValue(
        sql"SELECT detail FROM trap_hits ORDER BY id DESC LIMIT 1") == ""
