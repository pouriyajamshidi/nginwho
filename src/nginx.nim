from std/times import parse, format, utc
from std/strutils import splitWhitespace, endsWith, startsWith, strip,
    find, rfind, split, splitLines, toLowerAscii, allCharsInSet, Digits
from std/uri import parseUri
from std/os import findExe, fileExists
from std/osproc import execCmd
from std/strformat import fmt
from std/logging import info, error


type Log* = object
  date*: string
  remoteIP*: string
  httpMethod*: string
  requestURI*: string
  statusCode*: string
  responseSize*: string
  referrer*: string
  userAgent*: string
  nonDefault*: string
  remoteUser*: string


const
  dateFormat* = "yyyy-MM-dd HH:mm:ss" # how dates are given to the database, in UTC
  # the web server and the trap wait while a chunk is saved, so smaller is better. But a line
  # must fit in one, and the longest that nginx or our server writes by default is about 125 KB:
  # a URI, a referrer and a user agent of 8 KB each and a user of 6 KB, with every byte as \xNN
  readChunkBytes* = 128 * 1024


proc ensureNginxLogExists*(logPath: string) =
  ## Raises IOError when the log is missing
  info("Ensuring nginx log exists")

  if not fileExists(logPath):
    raise newException(IOError, fmt"nginx log file not found at: {logPath}")


proc ensureNginxExists*() =
  ## Raises OSError when nginx is not installed
  info("Ensuring nginx command exists")

  if findExe("nginx") == "":
    raise newException(OSError, "nginx command not found")


proc testNginxConfig(): bool =
  info("Testing nginx configuration")

  return execCmd("nginx -t") == 0


proc reloadNginx*(): bool =
  ## Returns whether the config test and the reload both worked
  info("Attempting to soft-reload nginx")

  if not testNginxConfig():
    error("nginx configuration test failed... Aborting reload")
    return false

  if execCmd("nginx -s reload") != 0:
    error("nginx process reload failed")
    return false

  info("nginx process reloaded successfully")
  return true


proc convertDateFormat(nginxDate: string): string =
  ## Turns nginx's `[10/Oct/2026:13:55:36 +0200]` into UTC. Local time would have an hour
  ## that comes twice, and one that is missing, when the clock changes
  parse(nginxDate, "[d/MMM/yyyy:HH:mm:ss ZZZ]", utc()).format(dateFormat)


proc isFromDomain*(referrer, domain: string): bool =
  ## True when the referrer is a page on `domain` or one of its subdomains. Only the host
  ## counts, so a search like `?q=example.com` on another site is kept
  let host = parseUri(referrer).hostname.toLowerAscii
  let domain = domain.toLowerAscii
  return host == domain or host.endsWith("." & domain)


proc parseLogEntry*(logLine: string, omit: string): Log =
  ## Reads a line in nginx's "combined" format:
  ## `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`
  ## A line that does not fit is kept whole in `nonDefault`
  # a line that does not fit is saved whole, with nothing else set
  let nonDefault = Log(nonDefault: logLine)

  # the request, referrer and user agent are quoted and can have spaces in them.
  # nginx writes a quote inside them as \x22, so every quote is the edge of a field
  let parts = logLine.split('"')
  if parts.len != 7 or parts[4].strip != "" or parts[6].strip != "":
    error(fmt"Could not parse: {logLine}")
    return nonDefault

  let head = parts[0].splitWhitespace()
  let request = parts[1]
  let status = parts[2].splitWhitespace()
  # the URI is everything between the method and the protocol, spaces and all
  let methodEnd = request.find(' ')
  let protocolStart = request.rfind(' ')
  # the status and size are saved as numbers
  let isNumbers = parts[2].allCharsInSet(Digits + {' '})
  if head.len != 5 or status.len != 2 or not isNumbers or protocolStart - methodEnd < 2:
    error(fmt"Could not parse: {logLine}")
    return nonDefault

  var log: Log
  log.remoteIP = head[0]
  # nginx writes "-" when the request had no user in its Authorization header
  if head[2] != "-":
    log.remoteUser = head[2]

  # Nginx 1.24.0 has decided to write weird and incorrect dates
  try:
    log.date = convertDateFormat(head[3] & " " & head[4])
  except ValueError as e:
    error(fmt"Failed parsing log date: {e.msg}")
    return nonDefault

  log.httpMethod = request[0 ..< methodEnd]

  var requestURI = request[methodEnd + 1 ..< protocolStart]
  # `/posts/x/` and `/posts/x` are one page, so the trailing slash is dropped. The same
  # goes for referrers, which is why a saved referrer never ends with a slash
  if requestURI.endsWith("/") and requestURI.len > 1:
    let stripped = requestURI.strip(leading = false, chars = {'/'})
    # a URI of only slashes, like `//` from scanners, is kept as sent. stripped it
    # would be empty, and the line would be saved as non-default
    if stripped != "":
      requestURI = stripped
  log.requestURI = requestURI

  log.statusCode = status[0]
  log.responseSize = status[1]

  var referrer = parts[3]
  if omit != "" and referrer.isFromDomain(omit):
    log.referrer = ""
  elif referrer == "-":
    log.referrer = ""
  else:
    if referrer.endsWith("/"):
      referrer = referrer.strip(leading = false, chars = {'/'})
    log.referrer = referrer

  log.userAgent = parts[5]
  # nginx writes "" for an empty User-Agent header. store it like a missing one
  if log.userAgent == "":
    log.userAgent = "-"

  # these columns are NOT NULL in the database. one empty value fails the insert of the
  # whole batch, so such a line is saved as non-default instead
  if "" in [log.date, log.remoteIP, log.httpMethod, log.requestURI,
      log.statusCode, log.responseSize, log.userAgent]:
    error(fmt"Could not parse: {logLine}")
    return nonDefault

  return log


type LastRead* = object
  ## The last line that was read before saving, and the offset right after it
  offset*: int64
  line*: string


proc offsetAfterLastInserted*(file: File, lastLog: Log, lastRead: LastRead): int64 =
  ## Returns the file offset to go on from after a restart. That is `lastRead`, when the file
  ## still has that line at that place. If not, the log was rotated or truncated, or the
  ## database is from an older version. Then it is right after the last line that matches
  ## `lastLog`, the last log saved in the database, or 0 when no line matches
  var line: string
  if lastRead.line != "":
    file.setFilePos(lastRead.offset - lastRead.line.len - 1)
    if file.readLine(line) and line == lastRead.line and
        file.getFilePos() == lastRead.offset:
      return lastRead.offset

  if lastLog.date == "":
    return 0

  file.setFilePos(0)
  let prefix = lastLog.remoteIP & " "
  while file.readLine(line):
    # parsing every line is slow, most lines are from another IP
    if not line.startsWith(prefix):
      continue

    let log = parseLogEntry(line, "")
    # keep going to the last match, the same request can repeat in the same second
    if log.date == lastLog.date and
    log.httpMethod == lastLog.httpMethod and
    log.requestURI == lastLog.requestURI:
      result = file.getFilePos()


proc readNewLines*(file: File, offset: var int64,
    maxBytes = readChunkBytes): seq[string] =
  ## Reads the complete lines added to the file since `offset`, up to `maxBytes`, and moves `offset` forward.
  ## The file stays open between reads, so lines written to it after a log rotation renamed it are still read
  # only allocate what was added, a full chunk for a few new lines wastes memory
  let toRead = min(maxBytes, file.getFileSize() - offset)
  if toRead <= 0:
    return

  file.setFilePos(offset)
  var data = newString(toRead)
  data.setLen(file.readChars(data))

  # leave a half written last line for the next read
  let lastNewline = data.rfind('\n')
  if lastNewline == -1:
    # a line longer than maxBytes never fits in one read, skip it instead of getting stuck
    if data.len == maxBytes:
      offset += maxBytes
    return

  offset += lastNewline + 1
  # cut in place instead of copying the chunk
  data.setLen(lastNewline)
  return data.splitLines()


proc isStaticAsset*(log: Log): bool =
  ## Fonts, scripts and styles that were served are not stored, they only add noise.
  ## A failed one is kept, bots look for files like /config.js to find secrets
  if log.statusCode notin ["200", "304"]:
    return false
  let path = log.requestURI.split('?', maxsplit = 1)[0]
  path.endsWith(".woff2") or path.endsWith(".js") or path.endsWith(".css")
