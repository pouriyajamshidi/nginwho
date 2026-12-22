## Runs the static server in this process and talks to it over a real socket

import std/[unittest, asyncdispatch, os]
from std/asyncnet import AsyncSocket, newAsyncSocket, connect, send, recv, close, wrapSocket,
    getPeerCertificates
from std/net import Port, newContext
from std/osproc import execCmd
from std/strutils import split, splitLines, startsWith, endsWith, strip, contains, count,
    repeat

from db_connector/db_sqlite import getValue, sql

from server import serve, accessLogLine, Request, header
from cdn import visitorIP, trustRanges, parseCidrsResponse, Fastly, fromCdn
from nginx import parseLogEntry
from std/options import none, get
from std/json import parseJson

from trap import TrapConfig, Tactic, trapHook
from database import getDbConnection

let tempDir = getTempDir() / "nginwho_test_server"
let root = tempDir / "site"
let logPath = tempDir / "access.log"
const port = Port(18089)

removeDir(tempDir)
createDir(root / "posts" / "hello")
writeFile(root / "index.html", "home")
writeFile(root / "posts" / "hello" / "index.html", "hello")
writeFile(root / "404.html", "custom 404")
writeFile(root / "style.css", "body{}")
writeFile(root / ".env", "SECRET=1")
createDir(root / ".well-known")
writeFile(root / ".well-known" / "security.txt", "contact")

asyncCheck serve(root, logPath, port, "127.0.0.1")

# the same site with the trap on and no nginx in front
const trapPort = Port(18093)
let trapLogPath = tempDir / "trap_access.log"
let trapDb = tempDir / "trap.db"
asyncCheck serve(root, trapLogPath, trapPort, "127.0.0.1", trapHook(TrapConfig(
    enabled: true, maxConnections: 10, maxSeconds: 60, dripMinMs: 0, dripMaxMs: 0,
    bombs: true, bombAfter: 100, agents: @[("deepseek", none(Tactic))]), trapDb))


proc request(raw: string, port = port): string =
  ## Sends a raw request and returns everything the server sends back until it closes
  proc run(): Future[string] {.async.} =
    let socket = newAsyncSocket()
    defer: socket.close()
    await socket.connect("127.0.0.1", port)
    await socket.send(raw)
    while true:
      let data = await socket.recv(4096)
      if data == "":
        break
      result.add(data)
  waitFor run()


proc get(path: string, headers = "", port = port): string =
  request("GET " & path & " HTTP/1.1\r\nHost: x\r\n" & headers &
      "Connection: close\r\n\r\n", port)


proc body(response: string): string =
  response.split("\r\n\r\n", maxsplit = 1)[1]


proc openIdle(count: int, port: Port): seq[AsyncSocket] =
  ## Connections that send nothing, like a slow client holding its place
  proc run(): Future[seq[AsyncSocket]] {.async.} =
    for _ in 1 .. count:
      let socket = newAsyncSocket()
      await socket.connect("127.0.0.1", port)
      result.add(socket)
  result = waitFor run()
  # let the server take them in
  waitFor sleepAsync(100)


proc closeAll(sockets: seq[AsyncSocket]) =
  for socket in sockets:
    socket.close()
  waitFor sleepAsync(100)


suite "server":
  test "serves index.html for the root":
    let response = get("/")
    check response.startsWith("HTTP/1.1 200 OK")
    check "Content-Type: text/html" in response
    check response.body == "home"

  test "redirects a directory without the trailing slash":
    let response = get("/posts/hello?a=1")
    check response.startsWith("HTTP/1.1 301")
    check "Location: /posts/hello/?a=1" in response
    check get("/posts/hello/").body == "hello"

  test "sends the custom 404 page":
    let response = get("/missing")
    check response.startsWith("HTTP/1.1 404")
    check response.body == "custom 404"
    check get("/style.css/").startsWith("HTTP/1.1 404")

  test "never leaves the root":
    check get("/../../etc/passwd").startsWith("HTTP/1.1 400")
    check get("/posts/%2e%2e/%2e%2e/../etc/passwd").startsWith("HTTP/1.1 400")

  test "only allows GET and HEAD":
    check request("POST / HTTP/1.1\r\n\r\n").startsWith("HTTP/1.1 405")
    let head = request("HEAD /style.css HTTP/1.1\r\nConnection: close\r\n\r\n")
    check "Content-Length: 6" in head
    check head.body == ""

  test "answers 304 when the file did not change":
    let
      response = get("/style.css")
      etag = response.split("ETag: ")[1].split("\r\n")[0]
      sameDate = "If-Modified-Since: " & response.split("Last-Modified: ")[1].split("\r\n")[0] & "\r\n"
    check get("/style.css", "If-None-Match: " & etag & "\r\n").startsWith("HTTP/1.1 304")
    check get("/style.css", "If-None-Match: W/" & etag & "\r\n").startsWith("HTTP/1.1 304")
    check get("/style.css", sameDate).startsWith("HTTP/1.1 304")
    # a file that changed twice in the same second has the same date but another etag
    check get("/style.css", "If-None-Match: \"old\"\r\n" & sameDate).startsWith("HTTP/1.1 200")

  test "keeps the connection open for more requests":
    let response = request("GET / HTTP/1.1\r\n\r\nGET /style.css HTTP/1.1\r\nConnection: close\r\n\r\n")
    check response.count("HTTP/1.1 200 OK") == 2

  test "rejects broken requests":
    check request("hello\r\n\r\n").startsWith("HTTP/1.1 400")
    check request("GET / HTTP/1.1\r\nno colon\r\n\r\n").startsWith("HTTP/1.1 400")
    # the rest of a too long line must not be read as a header of its own
    check request("GET / HTTP/1.1\r\nX: " & "a".repeat(8200) &
        "\r\nY: 1\r\n\r\n").startsWith("HTTP/1.1 400")
    var headers = ""
    for i in 1 .. 10:
      headers.add("X" & $i & ": " & "a".repeat(4000) & "\r\n")
    check request("GET / HTTP/1.1\r\n" & headers & "\r\n").startsWith("HTTP/1.1 400")
    # escape codes and line breaks could fake a log line or mess with a terminal
    check get("/a%1b[2Jb").startsWith("HTTP/1.1 400")
    check get("/a%0aINFO:%20fake").startsWith("HTTP/1.1 400")
    check request("GET / HTTP/1.1\r\nUser-Agent: a\x1b[2Jb\r\n\r\n").startsWith("HTTP/1.1 400")

  test "one IP can't take all the places":
    let idle = openIdle(32, port)
    check get("/") == ""
    closeAll(idle)
    check get("/").startsWith("HTTP/1.1 200")

  test "never serves dot files but .well-known":
    check get("/.env").startsWith("HTTP/1.1 404")
    check get("/.well-known/security.txt").body == "contact"

  test "a file the server may not read gets a 403 and a log line":
    writeFile(root / "secret.html", "secret")
    setFilePermissions(root / "secret.html", {})
    var file: File
    if open(file, root / "secret.html"):
      # root reads every file, run_tests.sh drops that power so this test runs
      file.close()
      skip()
    else:
      check get("/secret.html").startsWith("HTTP/1.1 403")
      check "\"GET /secret.html HTTP/1.1\" 403 " in readFile(logPath)
    removeFile(root / "secret.html")

  test "writes logs the nginx parser understands":
    discard get("/posts/hello/", "Referer: https://example.com/\r\nUser-Agent: Mozilla/5.0 (X11)\r\n")
    let log = parseLogEntry(readFile(logPath).strip().splitLines()[^1], "")
    check log.nonDefault == ""
    check log.remoteIP == "127.0.0.1"
    check log.httpMethod == "GET"
    check log.requestURI == "/posts/hello"
    check log.statusCode == "200"
    check log.responseSize == "5"
    check log.referrer == "https://example.com"
    check log.userAgent == "Mozilla/5.0 (X11)"

  test "escapes quotes in logs like nginx":
    let line = accessLogLine("1.2.3.4", "GET / HTTP/1.1", 200, 0, "", "a\"b")
    check line.endsWith("\"GET / HTTP/1.1\" 200 0 \"-\" \"a\\x22b\"\n")

  test "escapes every byte above ASCII in logs like nginx":
    let line = accessLogLine("1.2.3.4", "GET /\x9b HTTP/1.1", 200, 0, "\xc2\x9b", "“")
    check line.endsWith(r""""GET /\x9B HTTP/1.1" 200 0 "\xC2\x9B" "\xE2\x80\x9C"""" & "\n")


suite "server with the trap":
  test "probes are trapped, real files and typos are served as usual":
    check get("/", port = trapPort).body == "home"
    check get("/typo", port = trapPort).body == "custom 404"

    let env = get("/.env", port = trapPort)
    check env.startsWith("HTTP/1.1 200")
    check "AWS_ACCESS_KEY_ID" in env.body

    let hits = getDbConnection(trapDb).getValue(sql"SELECT request_uri FROM trap_hits")
    check hits == "/.env"
    # like nginx's access_log off for the trap, it keeps its own record
    check "/.env" notin readFile(trapLogPath)
    check "/typo" in readFile(trapLogPath)

  test "path traversal is trapped, whether the file is there or not":
    # a 400 for files that exist would tell the bot what is on the server
    check get("/../../../../../../../etc/passwd", port = trapPort).startsWith("HTTP/1.1 200")
    check get("/../../../../../../../etc/nothere", port = trapPort).startsWith("HTTP/1.1 200")
    check get("/..%5c..%5cwindows/win.ini", port = trapPort).startsWith("HTTP/1.1 200")
    # without the trap it is still a plain 400
    check get("/../../../../../../../etc/passwd").startsWith("HTTP/1.1 400")

  test "a real page asked for with a probing query is trapped, a real link's query is not":
    let probe = get("/?rest_route=/age-gate/v3/check&age_gate[lang]=../../wp-config",
        port = trapPort)
    check probe.startsWith("HTTP/1.1 200")
    check probe.body != "home"
    check get("/?ref=example.com", port = trapPort).body == "home"

  test "a POST is trapped, not answered with a 405":
    proc postAndLeave(): Future[string] {.async.} =
      let socket = newAsyncSocket()
      defer: socket.close()
      await socket.connect("127.0.0.1", trapPort)
      await socket.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nq=1")
      # the body never ends, so read the start and leave
      return await socket.recv(4096)

    check (waitFor postAndLeave()).startsWith("HTTP/1.1 200")
    let db = getDbConnection(trapDb)
    check db.getValue(sql"SELECT trap || ' ' || body FROM trap_hits ORDER BY id DESC LIMIT 1") ==
        "post q=1"

  test "a listed user agent is trapped even on a real page":
    let page = get("/", "User-Agent: DeepSeekBot\r\n", port = trapPort)
    check page.startsWith("HTTP/1.1 200")
    check page.body != "home"
    check get("/", "User-Agent: Mozilla/5.0\r\n", port = trapPort).body == "home"


# the same site behind a CDN whose ranges include 127.0.0.1
const cdnPort = Port(18095)
let cdnLogPath = tempDir / "cdn_access.log"
trustRanges(parseCidrsResponse(Fastly, parseJson(
    """{"addresses": ["127.0.0.0/8"], "ipv6_addresses": ["2a04:4e40::/32"]}""")).get)
asyncCheck serve(root, cdnLogPath, cdnPort, "127.0.0.1",
    realIP = proc (peer: string, req: Request): string =
  visitorIP(peer, req.header("Fastly-Client-IP")), fromCdn = fromCdn)


suite "server behind a CDN":
  test "logs the visitor's IP from the CDN's header":
    discard get("/", "Fastly-Client-IP: 203.0.113.7\r\n", port = cdnPort)
    check readFile(cdnLogPath).startsWith("203.0.113.7 - - [")

  test "the CDN's own addresses have no limit per IP":
    let idle = openIdle(32, cdnPort)
    check get("/", port = cdnPort).startsWith("HTTP/1.1 200")
    closeAll(idle)


# the same site over HTTPS, with a certificate made for the test
const tlsPort = Port(18097)
let cert = tempDir / "cert.pem"
let key = tempDir / "key.pem"
let trusted = tempDir / "trusted.pem" # the certificate the client trusts

proc makeCert(name: string) =
  doAssert execCmd("openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=" & name &
      " -addext subjectAltName=IP:127.0.0.1 -keyout " & key & " -out " & cert &
      " 2>/dev/null") == 0
  copyFile(cert, trusted)

makeCert("first")
asyncCheck serve(root, tempDir / "tls_access.log", tlsPort, "127.0.0.1",
    cert = cert, key = key)


proc tlsGet(path: string): tuple[response, cert: string] =
  ## Also returns the certificate the server sent, or "" when it is not the trusted one
  proc run(): Future[tuple[response, cert: string]] {.async.} =
    let socket = newAsyncSocket()
    defer: socket.close()
    newContext(caFile = trusted).wrapSocket(socket)
    await socket.connect("127.0.0.1", tlsPort)
    await socket.send("GET " & path & " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    while true:
      let data = await socket.recv(4096)
      if data == "":
        break
      result.response.add(data)
    for cert in socket.getPeerCertificates():
      result.cert = cert
  waitFor run()


suite "server with HTTPS":
  test "serves the site over HTTPS":
    let (response, cert) = tlsGet("/")
    check response.startsWith("HTTP/1.1 200 OK")
    check response.body == "home"
    check cert != ""

  test "plain HTTP gets nothing":
    check not get("/", port = tlsPort).startsWith("HTTP/1.1")

  test "a renewed certificate is used without a restart":
    let before = tlsGet("/").cert
    makeCert("second")
    let after = tlsGet("/").cert
    check after != ""
    check after != before

    # a broken one is not used, the last good one stays
    writeFile(cert, "not a certificate")
    check tlsGet("/").cert == after
