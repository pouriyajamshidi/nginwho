## A small static file server that writes nginx style access logs

import std/[asyncdispatch, net, httpcore, os]
from std/strutils import find, contains, strip, split, startsWith, endsWith,
    toHex, removePrefix, toLowerAscii, parseInt, join
from std/times import fromUnix, utc, format, now, getTime, toUnix, Time, `==`
from std/asyncnet import AsyncSocket, recvLine, recv, send, close, getPeerAddr,
    newAsyncSocket, setSockOpt, bindAddr, listen, accept, wrapConnectedSocket
from std/uri import decodeUrl
from std/strformat import fmt
from std/mimetypes import newMimetypes, getMimetype
from std/logging import info, error
from std/tables import Table, getOrDefault, mgetOrPut, `[]`, del


const
  maxLine = 8192
  maxHeaders = 100
  headTimeout* = 10_000 # milliseconds to send the headers, also the keep-alive timeout
  sendTimeout = 30_000 # milliseconds a client gets to take each piece of a response
  chunkBytes = 64 * 1024
  # visitors at once. each takes up to two open files, the socket and the file sent.
  # trapped bots don't count, the trap has its own limit
  maxVisitors = 400
  # so one IP can't take all the places. a CDN's own addresses have no limit
  maxPerIP = 32
  # all headers together, like nginx
  maxHeaderBytes = 32 * 1024
  # could fake a log line or mess with a terminal. a tab is fine
  controlChars = {'\0' .. '\x1f', '\x7f'} - {'\t'}


type
  Request* = object
    line*: string # the request line as it was sent, for the access log
    httpMethod*: string
    path*: string
    query*: string
    version*: string
    headers*: HttpHeaders

  TrapHook* = proc (client: AsyncSocket, req: Request,
      remoteIP: string, miss: bool): Future[bool]
    ## Sees every request first. `miss` is true when the server can't serve it, like
    ## nginx's error_page to the trap. Returns false when it does not take one, and
    ## the server answers as usual

  RealIP* = proc (peer: string, req: Request): string
    ## The visitor's IP, when a CDN in front puts it in a header

  FromCdn* = proc (ip: string): bool
    ## Whether a connection comes from the CDN in front

  Tls = object
    ## The certificate and key for HTTPS, loaded again when they change, like after a renewal
    cert, key: string
    changed: (Time, Time)
    context: SslContext


let mimes = newMimetypes()
var
  visitors = 0                 # being served right now, by any server in this process
  openFrom: Table[string, int] # connections open right now, per IP


proc header*(req: Request, name: string): string =
  if req.headers.hasKey(name): $req.headers[name] else: ""


proc httpDate(unixTime: int64): string =
  times.fromUnix(unixTime).utc.format("ddd, dd MMM yyyy HH:mm:ss 'GMT'")


proc responseHead*(status: HttpCode, keepAlive: bool, headers: openArray[(
    string, string)]): string =
  result = "HTTP/1.1 " & $status & "\r\n"
  result.add("Server: nginwho\r\n")
  result.add("Date: " & httpDate(times.getTime().toUnix) & "\r\n")
  for (name, value) in headers:
    result.add(name & ": " & value & "\r\n")
  result.add("Connection: " & (if keepAlive: "keep-alive" else: "close") & "\r\n\r\n")


proc sendTimed*(client: AsyncSocket, data: string) {.async.} =
  ## Gives up on clients that stop reading, so they can't hold the connection forever.
  ## No SafeDisconn, so a client that left raises instead of the rest of a big file
  ## being read and sent to nobody
  if not await client.send(data, flags = {}).withTimeout(sendTimeout):
    raise newException(IOError, "client stopped reading")


proc sendText(client: AsyncSocket, req: Request, status: HttpCode,
    keepAlive: bool, headers: seq[(string, string)] = @[]): Future[
        int] {.async.} =
  ## Sends a short plain text body such as "404 Not Found"
  let body = $status & "\n"
  var all = headers
  all.add(("Content-Type", "text/plain"))
  all.add(("Content-Length", $body.len))
  let head = responseHead(status, keepAlive, all)
  if req.httpMethod == "HEAD":
    await client.sendTimed(head)
    return
  await client.sendTimed(head & body)
  return body.len


proc sendFile(client: AsyncSocket, req: Request, path: string, status: HttpCode,
    keepAlive: bool): Future[tuple[status: HttpCode,
        bytesSent: int]] {.async.} =
  ## Sends a file in chunks so big files don't sit in memory.
  ## A file the server may not read gets a 403, like nginx
  var file: File
  if not open(file, path):
    return (Http403, await client.sendText(req, Http403, keepAlive))
  defer: file.close()

  let
    size = file.getFileSize()
    modified = getFileInfo(path).lastWriteTime.toUnix
    lastModified = httpDate(modified)
    # same as nginx: hex mtime and size
    etag = "\"" & toHex(modified).strip(trailing = false, chars = {'0'}) & "-" &
        toHex(size).strip(trailing = false, chars = {'0'}) & "\""

  var headers = @[
    ("Content-Type", mimes.getMimetype(path.splitFile.ext.strip(chars = {'.'}),
        "application/octet-stream")),
    ("Last-Modified", lastModified),
    ("ETag", etag),
  ]

  # the date only counts when no etag is sent, as it can't tell two changes in the same second apart
  let unchanged =
    # a CDN that compresses the file puts W/ before the etag, and browsers send it back like that
    if req.headers.hasKey("If-None-Match"): req.header("If-None-Match") in [etag, "W/" & etag, "*"]
    else: req.header("If-Modified-Since") == lastModified
  if status == Http200 and unchanged:
    await client.sendTimed(responseHead(Http304, keepAlive, headers))
    return (Http304, 0)

  result.status = status
  headers.add(("Content-Length", $size))
  var head = responseHead(status, keepAlive, headers)
  if req.httpMethod == "HEAD":
    await client.sendTimed(head)
    return

  # the headers go out together with the first piece of the file
  var buffer = newString(chunkBytes)
  while true:
    let n = file.readBuffer(buffer[0].addr, buffer.len)
    if n <= 0 and head == "":
      break
    await client.sendTimed(head & buffer[0 ..< n])
    head = ""
    result.bytesSent += n


proc isFile(path: string): bool =
  try: getFileInfo(path).kind == pcFile
  except OSError: false


proc hidden(path: string): bool =
  ## Dot files like .git and .env are never served, only .well-known for things like certificates.
  ## `..` starts with a dot too, so this also keeps a path from leaving the root
  for part in path.split('/'):
    if part.startsWith(".") and part != ".well-known":
      return true


proc resolve(root, urlPath: string): string =
  ## Same as try_files $uri $uri/ =404. Returns the file to send,
  ## "/" when a directory is asked for without the trailing slash and "" when nothing is found.
  ## A hidden path finds nothing, or the trap would tell which files exist outside the root
  if hidden(urlPath):
    return ""
  let path = root / urlPath
  if isFile(path) and not urlPath.endsWith("/"):
    return path
  try:
    if getFileInfo(path).kind == pcDir:
      if not urlPath.endsWith("/"):
        return "/"
      if isFile(path / "index.html"):
        return path / "index.html"
  except OSError:
    discard


proc badPath(path: string): bool =
  ## Tries to leave the root
  "/../" in path & "/"


proc respond(client: AsyncSocket, req: Request, root, file: string,
    keepAlive: bool):
    Future[tuple[status: HttpCode, bytesSent: int]] {.async.} =
  ## `file` is what `resolve` found for the request
  if req.httpMethod notin ["GET", "HEAD"]:
    return (Http405, await client.sendText(req, Http405, keepAlive))

  if badPath(req.path):
    return (Http400, await client.sendText(req, Http400, keepAlive))

  if file == "/":
    # one leading slash, or "//evil.com" would send the browser to another site
    let location = "/" & req.path.strip(trailing = false, chars = {'/'}) & "/" & req.query
    return (Http301, await client.sendText(req, Http301, keepAlive, @[(
        "Location", location)]))
  if file != "":
    return await client.sendFile(req, file, Http200, keepAlive)

  if isFile(root / "404.html"):
    return await client.sendFile(req, root / "404.html", Http404, keepAlive)
  return (Http404, await client.sendText(req, Http404, keepAlive))


proc escapeLog(value: string): string =
  ## Escapes quotes and unprintable bytes the same way nginx does
  for c in value:
    if c == '"' or c == '\\' or c < ' ' or c > '~':
      result.add("\\x" & toHex(ord(c), 2))
    else:
      result.add(c)


proc accessLogLine*(remoteIP, request: string, status, bytesSent: int,
    referrer, userAgent: string): string =
  ## Builds a line in nginx's default "combined" format
  let time = now().format("dd/MMM/yyyy:HH:mm:ss ZZZ")
  let referrer = if referrer == "": "-" else: escapeLog(referrer)
  fmt"""{remoteIP} - - [{time}] "{escapeLog(request)}" {status} {bytesSent} "{referrer}" "{escapeLog(userAgent)}"""" & "\n"


proc writeAccessLog(path, line: string) =
  # opening the file each time keeps working after logrotate moves it
  try:
    let file = open(path, fmAppend)
    defer: file.close()
    file.write(line)
  except IOError as e:
    error(fmt"Could not write to {path}: {e.msg}")


proc brokenLine(line: string): bool =
  ## recvLine gives back one byte more than maxLength when a line is too long,
  ## and the rest of the line would be read as the next one
  line.len >= maxLine or line.contains(controlChars)


proc readRequest*(client: AsyncSocket): Future[Request] {.async.} =
  ## Reads the request line and headers. An empty `line` means the client left,
  ## an empty `httpMethod` means the request is broken
  result.headers = newHttpHeaders()
  result.line = await client.recvLine(maxLength = maxLine)
  if result.line in ["", "\r\n"] or brokenLine(result.line):
    return

  var headerBytes = 0
  for i in 0 .. maxHeaders:
    let line = await client.recvLine(maxLength = maxLine)
    if line == "\r\n":
      break
    headerBytes += line.len
    let colon = line.find(':')
    if line == "" or brokenLine(line) or colon < 1 or i == maxHeaders or
        headerBytes > maxHeaderBytes:
      return
    result.headers.add(line[0 ..< colon].strip(), line[colon + 1 .. ^1].strip())

  let parts = result.line.split(' ')
  if parts.len != 3 or not parts[1].startsWith("/") or not parts[2].startsWith("HTTP/1."):
    return

  let target = parts[1].split('?', maxsplit = 1)
  result.path = decodeUrl(target[0], decodePlus = false)
  if result.path.contains(controlChars):
    return
  if target.len == 2:
    result.query = "?" & target[1]
  result.version = parts[2]
  result.httpMethod = parts[0]


proc readBody*(client: AsyncSocket, req: Request, limit: int): Future[
    string] {.async.} =
  ## Reads a small request body, such as a submitted login form. Bigger bodies are cut short
  var length = 0
  try:
    length = min(parseInt(req.header("Content-Length")), limit)
  except ValueError:
    return
  if length > 0:
    let reading = client.recv(length)
    if await reading.withTimeout(headTimeout):
      result = reading.read()


proc ipKey*(ip: string): string =
  ## An IPv6 user usually gets a whole /64, so they are counted by it
  try:
    let address = parseIpAddress(ip)
    if address.family == IpAddressFamily.IPv6:
      let bytes = address.address_v6
      # an IPv4 client on an IPv6 socket, like ::ffff:1.2.3.4
      if bytes[0 ..< 12] == [0'u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]:
        return bytes[12 .. 15].join(".")
      return $bytes[0 ..< 8]
  except ValueError:
    discard
  return ip


proc handleClient(client: AsyncSocket, root, logPath: string,
    trapHook: TrapHook, realIP: RealIP, fromCdn: FromCdn) {.async.} =
  inc visitors
  defer:
    dec visitors
    # with HTTPS, closing raises when the client left in the middle
    try: client.close()
    except CatchableError: discard

  try:
    var peer = client.getPeerAddr()[0]
    peer.removePrefix("::ffff:") # IPv4 clients on an IPv6 socket

    let key = if fromCdn != nil and fromCdn(peer): "" else: ipKey(peer)
    if key != "":
      if openFrom.getOrDefault(key) >= maxPerIP:
        return
      inc openFrom.mgetOrPut(key, 0)
    defer:
      if key != "":
        dec openFrom[key]
        if openFrom[key] == 0:
          openFrom.del(key)

    while true:
      let reading = client.readRequest()
      if not await reading.withTimeout(headTimeout):
        return
      let req = reading.read()
      if req.line in ["", "\r\n"]:
        return
      let remoteIP = if realIP != nil: realIP(peer, req) else: peer

      # found once, both the trap and the response need it
      let file = if req.httpMethod in ["GET", "HEAD"]: resolve(root, req.path) else: ""

      # the trap gets a look first: what would be a 404 or 405, and listed user agents.
      # it keeps its own record
      if trapHook != nil and req.httpMethod != "":
        let miss = file == ""
        # a trapped bot is not a visitor, so it doesn't take a real visitor's place
        dec visitors
        try:
          if await trapHook(client, req, remoteIP, miss):
            return
        finally:
          inc visitors

      # a request body is never read, so the connection can't be reused after one.
      # checking the header is there, not its value, as a second Content-Length could
      # hide a body that would be read as the next request
      let keepAlive = req.httpMethod != "" and req.version == "HTTP/1.1" and
          req.header("Connection").toLowerAscii != "close" and
          not req.headers.hasKey("Content-Length") and
          not req.headers.hasKey("Transfer-Encoding")

      let (status, bytesSent) =
        if req.httpMethod == "": (Http400, await client.sendText(req, Http400, false))
        else: await client.respond(req, root, file, keepAlive)

      writeAccessLog(logPath, accessLogLine(remoteIP, req.line, status.int,
          bytesSent, req.header("Referer"), req.header("User-Agent")))

      if not keepAlive:
        return
  except CatchableError:
    # clients disconnecting mid response is normal
    discard


proc lastChanged(cert, key: string): (Time, Time) =
  (getLastModificationTime(cert), getLastModificationTime(key))


proc loadTls(cert, key: string): SslContext =
  ## Raises IOError when the files can't be used
  try:
    # CVerifyNone, or browsers may ask visitors for a certificate of their own
    return newContext(verifyMode = CVerifyNone, certFile = cert, keyFile = key)
  except CatchableError as e:
    raise newException(IOError, fmt"Could not load the certificate {cert} and key {key}: {e.msg}")


proc newTls(cert, key: string): Tls =
  result = Tls(cert: cert, key: key, context: loadTls(cert, key))
  result.changed = lastChanged(cert, key)


proc context(tls: var Tls): SslContext =
  ## A renewed certificate is used from the next visitor on, no restart needed.
  ## A bad one is logged once and the old one kept until the files change again
  var changed: (Time, Time)
  try:
    changed = lastChanged(tls.cert, tls.key)
  except OSError:
    # in the middle of a renewal, or gone. the loaded one still works
    return tls.context
  if changed != tls.changed:
    tls.changed = changed
    try:
      let old = tls.context
      tls.context = loadTls(tls.cert, tls.key)
      # connections still using the old one keep it alive inside OpenSSL
      old.destroyContext()
      info(fmt"Loaded the new certificate {tls.cert}")
    except IOError as e:
      error(fmt"{e.msg}. Keeping the old one")
  return tls.context


proc serve*(root, logPath: string, port: Port, address = "::",
    trapHook: TrapHook = nil, realIP: RealIP = nil,
        fromCdn: FromCdn = nil, cert = "", key = "") {.async.} =
  ## Speaks HTTPS when `cert` and `key` are given, plain HTTP otherwise
  var tls: Tls
  if cert != "":
    tls = newTls(cert, key)

  let server = newAsyncSocket(if ':' in address: Domain.AF_INET6 else: Domain.AF_INET)
  server.setSockOpt(OptReuseAddr, true)
  try:
    server.bindAddr(port, address)
    server.listen()
  except OSError as e:
    # ports below 1024 need root or CAP_NET_BIND_SERVICE
    raise newException(OSError, fmt"Could not listen on [{address}]:{port}: {e.msg}")
  info(fmt"Serving {root} on [{address}]:{port}" & (if cert != "": " over HTTPS" else: ""))

  while true:
    try:
      let client = await server.accept()
      # sends at once, or the body waits up to 40 ms behind the headers on keep-alive
      client.setSockOpt(OptNoDelay, true, level = IPPROTO_TCP.cint)
      if visitors >= maxVisitors:
        client.close()
      else:
        if cert != "":
          wrapConnectedSocket(tls.context(), client, handshakeAsServer)
        asyncCheck handleClient(client, root, logPath, trapHook, realIP, fromCdn)
    except CatchableError as e:
      # like running out of open files. wait a bit instead of spinning on it
      error(fmt"Could not accept a connection: {e.msg}")
      await sleepAsync(100)
