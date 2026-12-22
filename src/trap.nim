## Plays with bots that probe for files we do not have.
## nginx hands its 403s, 404s and 405s to this server, the rest is up to us.
## User agents listed under [trap.agents] are trapped whatever they ask for.
## Every hit is saved in the `trap_hits` table with what we did about it

import std/asyncdispatch
from std/asyncnet import AsyncSocket, close, getPeerAddr, newAsyncSocket,
    setSockOpt, bindAddr, listen, accept
from std/net import Port, Domain, SOBool, OptReuseAddr, OptNoDelay, IPPROTO_TCP
from std/httpcore import HttpCode, Http200, Http404
from std/random import Rand, initRand, rand, sample
from std/hashes import hash
from std/tables import Table, toTable, `[]`, `[]=`, initTable, hasKey,
    mgetOrPut, pairs, clear, len
from std/strutils import toLowerAscii, contains, endsWith, startsWith, replace,
    split, strip, join
from std/strformat import fmt
from std/times import epochTime, now, utc, format
from std/uri import decodeUrl
from std/xmltree import escape
from std/options import Option, some, none, isSome, isNone, get
from std/logging import info, warn, error
from std/os import dirExists, walkDir, PathComponent, extractFilename
from db_connector/db_sqlite import DbConn

from nginx import dateFormat
from server import Request, TrapHook, readRequest, readBody, header,
    responseHead, headTimeout, sendTimed, ipKey
from database import TrapHit, getDbConnection, createTables, insertTrapHit, finishTrapHit
from report import printable


type
  Tactic* = enum
    ## What we do about it
    drip = "drip"       # a fake file, one byte at a time
    endless = "endless" # a body that never ends
    maze = "maze"       # fake folder listings that lead to more folders
    login = "login"     # a fake login that never lets them in
    bomb = "bomb"       # a gzip bomb

  Agent* = tuple
    ## A user agent to always trap. `name` is lowercase and matched anywhere in the
    ## User-Agent header. Without a tactic it gets what any bot gets for that path
    name: string
    tactic: Option[Tactic]

  TrapConfig* = object
    enabled*: bool
    port*: int = 7777
    maxConnections*: int = 200
    maxSeconds*: int = 900
    dripMinMs*: int = 500
    dripMaxMs*: int = 700
    bombs*: bool = true
    bombAfter*: int = 3 # trapped hits from one IP in a day before it gets a bomb
    maxSavedHitsADay*: int = 100_000 # from all IPs together, 0 for no limit
    maxBombsADay*: int = 100 # about 10 MB each to send, 0 for no limit
    agents*: seq[Agent] # first match wins
    files*: string # a folder of fake files to send in place of the built-in ones

  Trap = enum
    ## What the bot was after
    noTrap = "none"
    envFile = "env"
    creds = "creds"
    gitRepo = "git"
    wordpress = "wordpress"
    phpFile = "php"
    configFile = "config"
    backup = "backup"
    adminPanel = "admin"
    apiDebug = "api"
    rce = "rce"
    listedAgent = "agent" # a listed user agent asking for a normal page
    post = "post"         # a POST to a normal page, which a static site never takes


const
  # the fake files, by their file name
  builtinTemplates = {
    "env.txt": staticRead("traps/env.txt"),
    "credentials.txt": staticRead("traps/credentials.txt"),
    "git_config.txt": staticRead("traps/git_config.txt"),
    "config.json": staticRead("traps/config.json"),
    "passwd.txt": staticRead("traps/passwd.txt"),
    "actuator_env.json": staticRead("traps/actuator_env.json"),
    "login.html": staticRead("traps/login.html"),
    "phpinfo.html": staticRead("traps/phpinfo.html"),
  }.toTable
  # 1 MiB of zeros gzipped. gzip members can be glued together, so sending this
  # file over and over unpacks into one huge stream on their side
  zerosGz = staticRead("traps/zeros.gz")

  bombMembers = 10_000 # 1 MiB of zeros each, about 10 GB unpacked
  maxBodyBytes = 8192 # read of a trapped POST, enough for a login form
  # a path with one of these looks like a download, so it can get a bomb
  archives = [".gz", ".zip", ".tar", ".7z", ".rar", ".tgz"]

  # for the fake secrets
  alphanumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  base64Chars = alphanumeric & "+/"
  base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  hexChars = "0123456789abcdef"

  apps = ["acme", "northwind", "helios", "lumen", "vertex", "cobalt",
      "meridian", "quanta"]
  users = ["admin", "deploy", "jenkins", "svc-backup", "mgarcia", "twong", "pkoch"]
  # a few branch names for the endless git body. A new random name on each line
  # sent tools like git-dumper to fetch each one, and each one gave them more names.
  # One bot made 4.5 million requests this way, and nginx logged every one of them
  branches = ["main", "dev", "staging", "release", "hotfix"]

  # a flood of hits would fill the disk. past this, and past max_saved_hits_a_day,
  # they are still trapped, just not saved
  maxSavedHits = 1000 # per IP per day
  # IPs counted in a day. past it a new IP is not counted, so it never gets the bomb
  maxCountedIPs = 100_000
  maxSavedBytes = 1024 # of the URI, user agent, detail and body, and of the URI in the log

var
  templates = builtinTemplates         # the fake files we send
  active = 0                           # trapped connections right now
  hitsToday = initTable[string, int]() # how often we saw an IP (a /64 for IPv6) today
  savedToday = 0                       # hits saved today, from all IPs
  bombsToday = 0                       # bombs sent today, to all IPs
  today = ""


type
  Rng = ref object
    ## Rand in a ref so the async procs can carry it across an await
    state: Rand

  Played = ref object
    ## What a trap sent so far. A ref so the count survives a bot hanging up
    ## in the middle, which is how most traps end
    bytes: int
    detail: string # the fake secret handed out, or the credentials they tried


proc newRng(seed: int): Rng =
  Rng(state: initRand(seed))


proc rand(rng: Rng, slice: HSlice[int, int]): int =
  rng.state.rand(slice)


proc token(rng: Rng, length: int,
    alphabet = alphanumeric): string =
  for _ in 1 .. length:
    result.add(alphabet[rng.state.rand(alphabet.high)])


proc anyOf(path: string, needles: openArray[string]): bool =
  for needle in needles:
    if path.contains(needle):
      return true


proc fill(text: string, values: Table[string, string]): string =
  result = text
  for placeholder, value in values.pairs:
    result = result.replace(placeholder, value)


proc fakeValues(rng: Rng): Table[string, string] =
  ## Believable looking secrets. They are all made up and lead nowhere
  let app = rng.state.sample(apps)
  return {
    "{{APP}}": app,
    "{{HOST}}": app & ".io",
    "{{IP}}": fmt"10.{rng.rand(1 .. 254)}.{rng.rand(1 .. 254)}.{rng.rand(1 .. 254)}",
    "{{USER}}": rng.state.sample(users),
    "{{PASS}}": token(rng, 18),
    "{{PASS2}}": token(rng, 18),
    "{{PASS3}}": token(rng, 18),
    "{{AWS_KEY}}": "AKIA" & token(rng, 16, base32Chars),
    "{{AWS_KEY2}}": "AKIA" & token(rng, 16, base32Chars),
    "{{AWS_KEY3}}": "AKIA" & token(rng, 16, base32Chars),
    "{{AWS_SECRET}}": token(rng, 40, base64Chars),
    "{{AWS_SECRET2}}": token(rng, 40, base64Chars),
    "{{AWS_SECRET3}}": token(rng, 40, base64Chars),
    "{{STRIPE}}": "sk_live_" & token(rng, 24),
    "{{TOKEN}}": "ghp_" & token(rng, 36),
    "{{HEX}}": token(rng, 64, hexChars),
    "{{B64}}": token(rng, 43) & "=",
    "{{ID}}": token(rng, 24),
    "{{VERSION}}": fmt"{rng.rand(4 .. 6)}.{rng.rand(0 .. 9)}.{rng.rand(0 .. 9)}",
    "{{ERROR}}": "",
  }.toTable


proc fakeFile(trap: Trap, path: string, values: Table[string, string], rng: Rng):
    tuple[body, contentType, canary: string] =
  ## The fake file a bot gets for the path it asked for, and the fake secret in it
  ## that we can trace back to them. A file without a secret has no canary
  let p = path.toLowerAscii
  var
    name = "config.json"
    contentType = "application/json"
    secret = "{{AWS_KEY}}" # the placeholder that becomes the canary

  case trap
  of envFile:
    (name, contentType) = ("env.txt", "text/plain")
  of creds:
    if p.endsWith(".pem") or p.contains("id_rsa") or p.contains("key"):
      # the first line is enough to recognize the key
      let firstLine = token(rng, 64, base64Chars)
      var key = "-----BEGIN RSA PRIVATE KEY-----\n" & firstLine & "\n"
      for _ in 2 .. 25:
        key.add(token(rng, 64, base64Chars) & "\n")
      return (key & "-----END RSA PRIVATE KEY-----\n", "text/plain", firstLine)
    (name, contentType) = ("credentials.txt", "text/plain")
  of gitRepo:
    if p.endsWith("head"):
      return ("ref: refs/heads/main\n", "text/plain", "")
    (name, contentType, secret) = ("git_config.txt", "text/plain", "{{TOKEN}}")
  of phpFile:
    (name, contentType) = ("phpinfo.html", "text/html")
  of apiDebug:
    name = "actuator_env.json"
  of rce:
    (name, contentType, secret) = ("passwd.txt", "text/plain", "")
  of configFile, backup, wordpress, adminPanel, listedAgent, post, noTrap:
    discard

  let text = templates[name]
  # a file from the user may leave the secret out, and then there is nothing to trace
  let canary = if secret != "" and text.contains(secret): values[secret] else: ""
  return (fill(text, values), contentType, canary)


proc trapHead(status: HttpCode, headers: openArray[(string, string)]): string =
  ## A CDN must never cache a trap. Cloudflare caches .gz and .zip files, and a cached
  ## bomb goes out to the next bots without the trap seeing or saving them
  # not `@headers & (...)`, which crashes on Nim 2.2
  var all = @headers
  all.add(("Cache-Control", "no-store"))
  responseHead(status, false, all)


proc playLogin(client: AsyncSocket, req: Request, values: Table[string, string],
    rng: Rng, played: Played) {.async.} =
  ## A login page that takes its time and then says the password was wrong
  var page = values

  if req.httpMethod == "POST":
    # a real check would be quick. this one thinks about it for a while
    await sleepAsync(rng.rand(10_000 .. 30_000))
    page["{{ERROR}}"] = "<div class=\"error\"><strong>Error:</strong> " &
        "The password you entered is incorrect. Please try again.</div>"

  let body = fill(templates["login.html"], page)
  # a wrong password gets a 200 with the error on the page, like real WordPress.
  # a 401 would tell a careful bot the login is fake
  await client.sendTimed(trapHead(Http200, [
    ("Content-Type", "text/html; charset=UTF-8"),
    ("Content-Length", $body.len),
  ]))
  if req.httpMethod != "HEAD":
    await client.sendTimed(body)
    played.bytes = body.len


proc sendBomb(client: AsyncSocket, deadline: float, played: Played) {.async.} =
  ## About 10 MB on the wire, about 10 GB once they unpack it
  for _ in 1 .. bombMembers:
    if epochTime() > deadline:
      break
    await client.sendTimed(zerosGz)
    played.bytes.inc(zerosGz.len)


proc mazePage(rng: Rng, path: string): string =
  ## A folder listing whose links all lead to more folders
  # escaped, or a link with a script in the path would run it on our site
  let path = escape(path)
  result = fmt"""<!DOCTYPE html>
<html><head><title>Index of {path}</title></head>
<body><h1>Index of {path}</h1><hr><pre><a href="../">../</a>
"""
  for _ in 1 .. rng.rand(8 .. 20):
    let name = token(rng, rng.rand(4 .. 12), "abcdefghijklmnopqrstuvwxyz0123456789_-")
    let isDir = rng.rand(1 .. 3) > 1
    let link = if isDir: name & "/" else: name & ".tar.gz"
    result.add(fmt"""<a href="{link}">{link}</a>""" &
        fmt"                 2026-0{rng.rand(1 .. 9)}-{rng.rand(10 .. 28)} {rng.rand(10 .. 23)}:{rng.rand(10 .. 59)}" &
        fmt"  {rng.rand(1000 .. 999999)}" & "\n")
  result.add("</pre><hr></body></html>\n")


proc dripBody(client: AsyncSocket, body: string, cfg: TrapConfig, rng: Rng,
    deadline: float, played: Played) {.async.} =
  ## Sends a fake file one byte at a time. They almost never get to the end
  for c in body:
    if epochTime() > deadline:
      break
    await client.sendTimed($c)
    played.bytes.inc
    await sleepAsync(rng.rand(cfg.dripMinMs .. cfg.dripMaxMs))


proc endlessChunk(trap: Trap, rng: Rng, index: int,
    values: Table[string, string]): string =
  ## One more piece of a body that never ends
  case trap
  of backup:
    let
      email = token(rng, 8) & "@" & values["{{HOST}}"]
      password = "$2y$10$" & token(rng, 53, alphanumeric & "./")
    "INSERT INTO users VALUES (" & $index & ", '" & email & "', '" & password & "');\n"
  of wordpress:
    "<member><name>" & token(rng, 12) & "</name><value><string>" &
        token(rng, 40) & "</string></value></member>\n"
  of gitRepo:
    token(rng, 40, hexChars) & "\trefs/heads/" & rng.state.sample(branches) & "\n"
  else:
    "{\"id\": " & $index & ", \"token\": \"" & token(rng, 32) & "\"},\n"


proc dripEndless(client: AsyncSocket, trap: Trap, values: Table[string, string],
    cfg: TrapConfig, rng: Rng, deadline: float, played: Played) {.async.} =
  var index = 0
  while epochTime() < deadline:
    let chunk = endlessChunk(trap, rng, index, values)
    await client.sendTimed(chunk)
    played.bytes.inc(chunk.len)
    index.inc
    await sleepAsync(rng.rand(cfg.dripMinMs .. cfg.dripMaxMs))


proc play(client: AsyncSocket, req: Request, trap: Trap, tactic: Tactic,
    cfg: TrapConfig, rng: Rng, played: Played) {.async.} =
  ## Runs one trap until the bot leaves or the time runs out.
  ## Progress goes into `played` as it happens, so a bot hanging up still leaves a record
  let
    deadline = epochTime() + cfg.maxSeconds.float
    values = fakeValues(rng)

  case tactic
  of login:
    await client.playLogin(req, values, rng, played)
  of bomb:
    # a download keeps its gzip through Cloudflare, a page gets unpacked by the client
    let download = req.path.toLowerAscii.anyOf(archives)
    var headers = @[("Content-Type", if download: "application/gzip" else: "text/plain")]
    if not download:
      headers.add(("Content-Encoding", "gzip"))
    await client.sendTimed(trapHead(Http200, headers))
    if req.httpMethod != "HEAD":
      await client.sendBomb(deadline, played)
  of maze:
    let body = mazePage(rng, req.path)
    await client.sendTimed(trapHead(Http200, [
      ("Content-Type", "text/html"), ("Content-Length", $body.len)]))
    if req.httpMethod != "HEAD":
      await client.dripBody(body, cfg, rng, deadline, played)
  of endless:
    await client.sendTimed(trapHead(Http200, [("Content-Type", "text/plain")]))
    if req.httpMethod != "HEAD":
      await client.dripEndless(trap, values, cfg, rng, deadline, played)
  of drip:
    let (body, contentType, canary) = fakeFile(trap, req.path, values, rng)
    # credentials they sent tell us more than the canary
    if played.detail == "":
      played.detail = canary
    await client.sendTimed(trapHead(Http200, [
      ("Content-Type", contentType), ("Content-Length", $body.len)]))
    if req.httpMethod != "HEAD":
      await client.dripBody(body, cfg, rng, deadline, played)


proc classifyQuery(query: string): Trap =
  ## What the bot was looking for in the query alone, like ?filename=file:///root/.ssh/id_rsa.
  ## A real link's ?ref= or ?utm_source= is not trapped
  if query == "":
    return noTrap
  let q = decodeUrl(query).toLowerAscii

  # files on the server, the cloud's metadata service that hands out its keys,
  # and scripts they hope we show back
  if q.anyOf(["file://", "php://", "/etc/", "/proc/", "/root/", "../", "..\\", "win.ini",
              "169.254.169.254", "metadata.google", "<script", "unix:"]):
    return rce
  # WordPress takes its API calls in the query too, like /?rest_route=/wp/v2/users
  if q.contains("rest_route"):
    return wordpress
  if q.contains("phpinfo"):
    return phpFile

  return noTrap


proc hasName(path: string, names: openArray[string]): bool =
  ## Whether a folder or file in the path has one of these names, whatever its extension.
  ## For common words, which a real post can have too: "token" is in /token.json and
  ## /api/token/, but not in /posts/token_bucket/
  for part in path.split('/'):
    if part.strip(trailing = false, chars = {'.', '_'}).split('.')[0] in names:
      return true


proc classify*(path: string, query = ""): Trap =
  ## What the bot was looking for. The query only counts when it probes, see
  ## classifyQuery, so a real link with a query is not trapped
  let p = path.toLowerAscii

  # search engines ask for sitemaps a site may not have, like /sitemap.xml.gz,
  # which would look like a backup
  if p.contains("sitemap"): return classifyQuery(query)
  # Spring boot endpoints first, so /actuator/env is not read as a plain .env file
  if p.anyOf(["actuator", "jolokia", "heapdump"]): return apiDebug
  if p.anyOf([".env", "/env.", "__env", "sendgrid", ".dev.vars"]) or p.endsWith("/env") or
      p.hasName(["environ", "environment", "environments"]): return envFile
  if p.anyOf([".git", ".svn", ".hg", ".bzr"]): return gitRepo
  if p.anyOf(["wp-", "wordpress", "xmlrpc", "wlwmanifest", "web-stories", "readme.html",
      "license.txt"]) or p.endsWith("/wp"): return wordpress
  if p.anyOf([".aws", "aws.json", "aws.yml", "aws.yaml", "credential", ".ssh", "id_rsa",
              "id_ed25519", ".npmrc", ".pypirc", ".netrc", ".s3cfg", ".boto",
              "rclone",
              "firebase", "terraform", "gcp", "stripe",
              "serviceaccount",
              "service-account", "service_account", "sa.json", "key.json",
              "privatekey",
              "private-key", "keyfile", ".key", ".pem", ".bash", ".zsh",
              ".claude", ".mcp",
              ".cursor", ".codex",
              # keys for AI and other paid APIs, and logins for databases and mail
              "anthropic", "openai", "groq", "vertex", "bedrock", "litellm", "opencode",
              "keys.json", "twilio", "mailgun", "google-services",
              "gc-service", "aws-exports", "azure", ".pgpass", ".my.cnf", ".msmtprc",
              "s3cmd", "boto.cfg", "dbeaver", ".yarnrc", ".htpasswd", ".tfvars"]) or
      p.hasName(["secret", "secrets", "client_secret", "client_secrets", "user_secrets",
                 "secret_token", "token", "tokens", "vault", "vault-token"]):
    return creds
  if p.anyOf([".sql", ".bak", ".old", ".zip", ".tar", ".gz", ".tgz", ".rar",
              ".7z", ".swp", ".log", "error_log", ".dump", ".dmp", ".backup"]) or
      p.endsWith(".db") or p.hasName(["dump", "dumps", "backup", "backups"]):
    return backup
  # path traversal: ../ on linux, ..\ on windows, ..; for tomcat. the path is already
  # decoded, so %2e%2e and %5c are the ones encoded twice
  if p.anyOf(["../", "..\\", "..;", "%2e%2e", "%5c"]) or p.endsWith("/.."):
    return rce
  # /cmd, /cmd.php and /proc/self/cmdline, but not the /cmd/ folder of a Go project
  # in a link, like pkg.go.dev/github.com/cilium/ebpf/cmd/bpf2go/
  if p.anyOf(["passwd", "/bin/sh", "jndi", "${", "cgi-bin",
              "/cmd.", "/cmd_", "cmdline", "/cmdb", "getcmd", ".sh", ".asp",
              ".jsp", ".cgi", "php-cgi",
              "/functionrouter", "/etc/", "/proc/"]) or p.endsWith("/cmd") or
      p.hasName(["shell", "webshell", "eval", "eval-stdin"]):
    return rce
  # admin and login pages before .php, so a login page like /administrator/index.php
  # gets the fake login that harvests credentials, not the generic php trap
  if p.anyOf(["admin", "login", "signin", "sign-in", "signup", "dashboard",
              "backoffice", "webmail", "cpanel", "/manager", "file-manager",
              "/auth", "reset-password",
              "forgot-password", "/ecp/", "zabbix",
              # VPN and appliance logins
              "logonpoint", "/vpn/", "webinterface", "fortisandbox", "/aspera",
              # dashboards of Laravel and Rails, and phpMyAdmin's short name
              "/horizon", "/pulse", "/nova", "/filament", "/sidekiq", "/letter_opener",
              "/pma"]) or
      p.hasName(["register", "console", "portal", "secure", "account", "accounts",
                 "create-account", "new-account", "panel", "control-panel",
                 "controlpanel"]):
    return adminPanel
  if p.anyOf([".php", "phpinfo", "_profiler", "_ignition",
              "php_info", "php-info", "artisan", "debugbar", "livewire", "telescope",
              # Joomla
              "/plugins/editors", "/media/system/", "/language/en-gb"]):
    # the query can tell more, like /index.php?rest_route=/wp/v2/users for WordPress
    let fromQuery = classifyQuery(query)
    return if fromQuery != noTrap: fromQuery else: phpFile
  if p.anyOf(["config", "settings", "application.yml", "application.properties",
              # not just "docker", which is also a tag on a blog
              ".docker", "/dockerfile.", "docker-compose.",
              ".vscode", ".idea", "sftp", ".htaccess",
              "serverless",
              "vercel", "netlify", ".travis", "gradle", "package.json",
              "composer.json",
              "manifest.json", ".vite", "values.yaml", ".toml", ".ds_store", ".amplifyrc",
              "sugar_version", "database.", "parameters.yml", "phinx", "schema.prisma",
              "airflow.cfg", "application-", "deploy.json", "/conf.", ".conf", "main.cf",
              "sendmail.cf", "web.xml", "compose.y", "sam-template",
              # lock files and project files, which list what the app is built from
              ".lock", "gemfile", "pipfile", "go.sum", "go.mod", "requirements.txt",
              "pnpm-", "lerna.json", "nx.json", "turbo.json", "rush.json", "cdk.json",
              "pulumi.y", "railway.json", "/app.json", "postman", "/node_modules",
              "server.js", "meta-inf",
              # source maps, which hold the source code
              "js.map", ".css.map"]) or p.endsWith("/dockerfile"):
    return configFile
  if p.anyOf(["/api", "graphql", "swagger", "openapi", "/debug", "server-status",
              "server-info", "/info", "/health", "/mcp", "/sse", "/metrics",
              "/solr",
              "/vendor", "autodiscover", "/owa", "/hudson", "/jenkins",
              "/nacos", "/druid", ".axd", "/v2/_catalog", "__debug__", "/_next/", "/_flight",
              "/rails/", "/inngest", "read-document", "exec-py", "/invoke", "/v1/models",
              "/elmah", "/rest/", "/cf_scripts", "/cfide", "/_payload",
              "/postgres/", "rds-data", "/geoserver",
              # Docker and etcd left open
              "/containers/json", "/v2/keys"]):
    return apiDebug
  return classifyQuery(query)


proc tacticForPath(trap: Trap, p: string): Tactic =
  ## What a bot gets for a path, `p` is lowercase
  case trap
  of wordpress:
    # admin-ajax.php takes plugin calls, mostly asking for files like wp-config.php.
    # a login page there gets no password, and bots leave before its slow answer
    if p.contains("admin-ajax"): drip
    elif p.anyOf(["login", "wp-admin"]): login
    elif p.contains("xmlrpc"): endless
    else: drip
  of adminPanel: login
  of backup:
    if p.anyOf(archives): bomb else: endless
  of phpFile:
    if p.anyOf(["phpinfo", "info.php"]): drip else: bomb
  of gitRepo:
    if p.endsWith("/config") or p.endsWith("head"): drip else: maze
  of apiDebug:
    if p.anyOf(["actuator", "env", "config"]): drip else: endless
  of post: endless
  else: drip


proc tacticFor(trap: Trap, path: string, repeatOffender, gzip: bool,
    cfg: TrapConfig, chosen = none(Tactic)): Tactic =
  ## `chosen` is the tactic set for a listed user agent, which always wins.
  ## `gzip` is whether the request said it takes gzip
  let p = path.toLowerAscii

  if chosen.isSome:
    result = chosen.get
  else:
    result = tacticForPath(trap, p)
    # someone who keeps coming back has earned a bomb
    if repeatOffender and result != login:
      result = bomb

  # a client that does not take gzip, like curl, hangs up before the bomb does anything
  if result == bomb and not (cfg.bombs and gzip):
    result = endless


proc findAgent*(userAgent: string, cfg: TrapConfig): Option[Agent] =
  ## The first listed user agent found in the User-Agent header
  let ua = userAgent.toLowerAscii
  for agent in cfg.agents:
    if ua.contains(agent.name):
      return some(agent)


proc startDay() =
  ## Drops yesterday's counts
  let day = now().format("yyyy-MM-dd")
  if day != today:
    today = day
    hitsToday.clear()
    savedToday = 0
    bombsToday = 0


proc countHit*(ip: string): int =
  ## How often we saw an IP today, this hit included. An IPv6 user is counted by
  ## their /64, so moving to another address in it does not start over
  startDay()
  let key = ipKey(ip)
  if not hitsToday.hasKey(key) and hitsToday.len >= maxCountedIPs:
    return 1
  hitsToday.mgetOrPut(key, 0).inc
  return hitsToday[key]


proc takeSave(ip: string, hits: int, cfg: TrapConfig): bool =
  ## Whether this hit may still be saved today, and counts it if so. `hits` comes from
  ## countHit, which also drops yesterday's counts
  result = hits <= maxSavedHits and
      (cfg.maxSavedHitsADay == 0 or savedToday < cfg.maxSavedHitsADay)
  if result:
    savedToday.inc
  # an unsaved hit writes no "Trapping" line either, so say once when they stop,
  # or a flood would not show up on the trap's side of the dashboard at all
  if hits == maxSavedHits + 1:
    warn(fmt"Stopped saving trap hits from {ip} for today, it passed {maxSavedHits}. It is still trapped")
  if result and savedToday == cfg.maxSavedHitsADay:
    warn(fmt"Stopped saving trap hits for today, {savedToday} were saved. Bots are still trapped")


proc takeBomb(cfg: TrapConfig): bool =
  ## Whether a bomb may still be sent today, and counts it if so. Call it after countHit,
  ## which drops yesterday's counts
  result = cfg.maxBombsADay == 0 or bombsToday < cfg.maxBombsADay
  if result:
    bombsToday.inc


proc xmlrpcCredentials(body: string): string =
  ## Pulls the usernames and passwords out of an XML-RPC call to wp.getUsersBlogs, which
  ## takes them as its only two strings. system.multicall packs many such calls in one
  if not body.contains("getUsersBlogs"):
    return ""
  var values: seq[string]
  for part in body.split("<string>")[1 .. ^1]:
    let value = part.split("</string>", maxsplit = 1)[0]
    # the method names inside a system.multicall
    if not value.endsWith("getUsersBlogs"):
      values.add(value)

  var tried: seq[string]
  for i in countup(0, values.len - 2, 2):
    tried.add(values[i] & ":" & values[i + 1])
  if tried.len == 0:
    return ""
  return "tried " & tried.join(", ")


proc submittedCredentials*(body: string): string =
  ## Pulls the username and password out of a posted login form or XML-RPC call
  if body.contains("<methodCall>"):
    return xmlrpcCredentials(body)

  var user: string
  var password = none(string)
  for field in body.split('&'):
    let pair = field.split('=', maxsplit = 1)
    if pair.len != 2:
      continue
    case pair[0]
    of "log", "username", "user", "email", "name": user = decodeUrl(pair[1])
    of "pwd", "password", "pass", "passwd": password = some(decodeUrl(pair[1]))
    else: discard

  # a name without a password field asks whether the user exists, it is not a login
  if password.isNone or (user == "" and password.get == ""):
    return ""
  return fmt"tried {user}:{password.get}"


proc trapFor(req: Request, agent: Option[Agent], miss: bool): Trap =
  ## What the bot was after, or noTrap for a request to answer as usual.
  ## `agent` is the listed user agent it came from, if any
  # with --serve every request comes here, and a page we can serve is only trapped
  # for a listed user agent or a query that probes, so most skip classify
  if agent.isNone and not miss and classifyQuery(req.query) == noTrap:
    return noTrap
  result = classify(req.path, req.query)
  # a static site takes only GET and HEAD, so anything else comes from a bot.
  # nginx answers it with a 405 and sends it here, and --serve does the same
  if result == noTrap and req.httpMethod notin ["GET", "HEAD"]:
    result = post
  if result == noTrap and agent.isSome:
    result = listedAgent


proc saveHit(db: DbConn, req: Request, ip: string, trap: Trap, tactic: Tactic,
    body: string): int64 =
  ## Saves who tried what, and returns the id to fill in the rest with finishTrapHit
  return db.insertTrapHit(TrapHit(
    date: now().utc.format(dateFormat),
    remoteIP: ip,
    httpMethod: req.httpMethod,
    requestURI: substr(req.path & req.query, 0, maxSavedBytes - 1),
    userAgent: substr(req.header("User-Agent"), 0, maxSavedBytes - 1),
    trap: $trap,
    tactic: $tactic,
    body: substr(body, 0, maxSavedBytes - 1),
  ))


proc trapRequest(client: AsyncSocket, req: Request, ip: string, cfg: TrapConfig,
    db: DbConn, miss: bool): Future[bool] {.async.} =
  ## Plays with the bot when the request is a probe we could not serve (`miss`), or
  ## comes from a listed user agent. Returns false when it is neither or the trap is
  ## full, so the caller answers as usual
  let agent = findAgent(req.header("User-Agent"), cfg)
  let trap = trapFor(req, agent, miss)
  if trap == noTrap:
    return false
  if active >= cfg.maxConnections:
    return false
  # counted before the first await, or many slow POSTs at once would all get past the check
  active.inc
  defer: active.dec

  let hits = countHit(ip)
  let save = takeSave(ip, hits, cfg)
  let chosen = if agent.isSome: agent.get.tactic else: none(Tactic)
  # "after N hits": the first N get played with, the next one gets the bomb
  let gzip = req.header("Accept-Encoding").toLowerAscii.contains("gzip")
  var tactic = tacticFor(trap, req.path, hits > cfg.bombAfter, gzip, cfg, chosen)
  # past the day's bombs, a body that never ends costs us far less to send.
  # a HEAD request gets no body, so it does not use up a bomb
  if tactic == bomb and req.httpMethod != "HEAD" and not takeBomb(cfg):
    tactic = endless
  # syslog cuts a line at 8 KB, and the dashboard needs the trap's name at its end.
  # printable makes up to four characters out of a byte, so this is 4 KB at most
  let shownURI = printable(substr(req.path & req.query, 0, maxSavedBytes - 1))
  if save:
    info(fmt"Trapping {ip} in the {tactic} for {shownURI} ({trap})")

  # the same bot asking for the same file twice sees the same fake content
  let rng = newRng(hash(ip & req.path))
  let started = epochTime()
  # a POST or PUT body holds the password they tried, or the code they hoped to run
  let body = if req.httpMethod notin ["GET", "HEAD"]: await client.readBody(req, maxBodyBytes)
             else: ""

  # the hit is saved before the trap starts, so we know who tried what right away.
  # a slow drip can hold a bot that already hung up for a long time before a send fails
  let id = if save: db.saveHit(req, ip, trap, tactic, body) else: -1

  let played = Played(detail: submittedCredentials(body))
  try:
    await client.play(req, trap, tactic, cfg, rng, played)
  except CatchableError:
    # a bot hanging up mid trap is the normal ending
    discard
  finally:
    # fill in what we ended up sending and how long we held them
    let seconds = int(epochTime() - started)
    db.finishTrapHit(id, played.bytes, seconds,
        substr(played.detail, 0, maxSavedBytes - 1))
    # the dashboard adds these up to show how much bot time we wasted
    if save:
      info(fmt"Trap held {ip} for {seconds} seconds in the {tactic} for {shownURI}, sent {played.bytes} bytes")
  return true


proc sendNotFound(client: AsyncSocket) {.async.} =
  ## nginx turns this into the real 404 page of the site
  const body = "404 Not Found\n"
  await client.sendTimed(trapHead(Http404, [
    ("Content-Type", "text/plain"), ("Content-Length", $body.len)]))
  await client.sendTimed(body)


proc handle(client: AsyncSocket, cfg: TrapConfig, db: DbConn) {.async.} =
  defer: client.close()

  try:
    let reading = client.readRequest()
    if not await reading.withTimeout(headTimeout):
      return
    let req = reading.read()
    if req.httpMethod == "":
      return

    # nginx sits in front and knows the real IP thanks to the CDN's header
    var ip = req.header("X-Real-IP")
    if ip == "":
      ip = client.getPeerAddr()[0]

    # nginx only sends what it could not serve, or blocked
    if not await client.trapRequest(req, ip, cfg, db, miss = true):
      await client.sendNotFound()
  except CatchableError:
    # a failure before the trap even starts, nothing to record
    discard


proc loadTemplates*(dir: string): Table[string, string] =
  ## The built-in fake files, with the ones in `dir` that have the same name in their
  ## place. A file we can't use is logged and the built-in one is kept, so the trap
  ## always has something to send
  result = builtinTemplates
  if dir == "":
    return
  if not dirExists(dir):
    error(fmt"Trap files folder {dir} does not exist. Using the built-in files")
    return

  for kind, path in walkDir(dir):
    let name = extractFilename(path)
    if kind notin {pcFile, pcLinkToFile} or not result.hasKey(name):
      warn(fmt"Trap file {path} does not have the name of a built-in file, so it is not used")
      continue
    try:
      let text = readFile(path)
      if text == "":
        error(fmt"Trap file {path} is empty. Using the built-in {name}")
        continue
      result[name] = text
      info(fmt"Trap sends {path} in place of the built-in {name}")
    except IOError as e:
      error(fmt"Could not read trap file {path}: {e.msg}. Using the built-in {name}")


proc setupTrap(cfg: TrapConfig, dbPath: string): DbConn =
  ## What trap and trapHook both need before the first request: the fake files and the database
  templates = loadTemplates(cfg.files)
  result = getDbConnection(dbPath)
  createTables(result)


proc trapHook*(cfg: TrapConfig, dbPath: string): TrapHook =
  ## For --serve, where no nginx sits in front: the server hands its requests to the trap itself
  let db = setupTrap(cfg, dbPath)
  return proc (client: AsyncSocket, req: Request, remoteIP: string,
      miss: bool): Future[bool] =
    client.trapRequest(req, remoteIP, cfg, db, miss)


proc trap*(cfg: TrapConfig, dbPath: string) {.async.} =
  ## Listens for the requests nginx could not answer
  const address = "127.0.0.1"
  let db = setupTrap(cfg, dbPath)

  let server = newAsyncSocket(Domain.AF_INET)
  server.setSockOpt(OptReuseAddr, true)
  try:
    server.bindAddr(Port(cfg.port), address)
    server.listen()
  except OSError as e:
    raise newException(OSError, fmt"Trap could not listen on {address}:{cfg.port}: {e.msg}")
  info(fmt"Trap is open on {address}:{cfg.port}")

  while true:
    try:
      let client = await server.accept()
      # sends at once, so a drip goes out a byte at a time and nothing waits behind the headers
      client.setSockOpt(OptNoDelay, true, level = IPPROTO_TCP.cint)
      asyncCheck handle(client, cfg, db)
    except CatchableError as e:
      # like running out of open files. wait a bit instead of spinning on it
      error(fmt"Trap could not accept a connection: {e.msg}")
      await sleepAsync(100)
