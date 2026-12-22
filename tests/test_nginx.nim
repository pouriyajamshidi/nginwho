import std/[unittest, os, json]
from std/posix import tzset
from std/options import isSome, isNone, get
from std/strutils import contains, count, repeat

from nginx import Log, parseLogEntry, isStaticAsset, isFromDomain, readNewLines,
    LastRead, offsetAfterLastInserted
from cdn import Cdn, getCurrentEtag, parseCidrsResponse,
    populateReverseProxyFile, trustRanges, updateNginx, visitorIP

# a time zone with summer time, UTC+1 and UTC+2, so mixing up local time and UTC shows.
# written out with its rules instead of as Europe/Amsterdam, so it works without tzdata
putEnv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
tzset()

let tempDir = getTempDir() / "nginwho_test_nginx"
createDir(tempDir)


suite "parseLogEntry":
  # nginx default "combined" format
  const line = """203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET /blog/post/ HTTP/1.1" 200 5120 "https://example.com/" "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0""""

  test "parses every field of a combined log line":
    let log = parseLogEntry(line, "")
    check log.remoteIP == "203.0.113.7"
    check log.date == "2026-09-13 10:15:32"
    check log.httpMethod == "GET"
    check log.requestURI == "/blog/post"
    check log.statusCode == "200"
    check log.responseSize == "5120"
    check log.referrer == "https://example.com"
    check log.userAgent == "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"
    check log.nonDefault == ""

  test "keeps the root URI":
    let log = parseLogEntry("""203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET / HTTP/1.1" 200 1 "-" "curl/8.0"""", "")
    check log.requestURI == "/"

  test "a URI of only slashes is kept as sent":
    let log = parseLogEntry("""203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET // HTTP/1.1" 200 1 "-" "curl/8.0"""", "")
    check log.requestURI == "//"

  test "the remote user is read, and a missing one is stored as empty":
    check parseLogEntry(line, "").remoteUser == ""
    let log = parseLogEntry("""203.0.113.7 - admin [13/Sep/2026:10:15:32 +0000] "GET / HTTP/1.1" 401 1 "-" "curl/8.0"""", "")
    check log.remoteUser == "admin"
    check log.nonDefault == ""

  test "a missing referrer is stored as empty":
    let log = parseLogEntry("""203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET / HTTP/1.1" 200 1 "-" "curl/8.0"""", "")
    check log.referrer == ""
    check log.userAgent == "curl/8.0"

  test "a referrer with spaces is read whole":
    let log = parseLogEntry("""203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET / HTTP/1.1" 200 1 "https://example.com/a b" "curl/8.0"""", "")
    check log.referrer == "https://example.com/a b"
    check log.userAgent == "curl/8.0"
    check log.nonDefault == ""

  test "an empty user agent is stored like a missing one":
    let log = parseLogEntry("""203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET / HTTP/1.1" 200 1 "-" """"", "")
    check log.userAgent == "-"
    check log.nonDefault == ""

  test "omitted referrer is dropped":
    check parseLogEntry(line, "example.com").referrer == ""
    check parseLogEntry(line, "other.org").referrer == "https://example.com"

  test "only the referrer's domain and its subdomains are omitted":
    check isFromDomain("https://example.com/posts/x/", "example.com")
    check isFromDomain("https://www.Example.com", "example.com")
    check isFromDomain("http://blog.example.com:8080/", "example.com")
    check not isFromDomain("https://google.com/search?q=example.com", "example.com")
    check not isFromDomain("https://notexample.com", "example.com")
    check not isFromDomain("https://example.com.evil.org", "example.com")
    check not isFromDomain("-", "example.com")

  test "IPv6 clients":
    let log = parseLogEntry("""2001:db8::1 - - [01/Jan/2026:00:00:00 +0000] "POST /api HTTP/2.0" 201 0 "-" "curl/8.0"""", "")
    check log.remoteIP == "2001:db8::1"
    check log.httpMethod == "POST"
    check log.date == "2026-01-01 00:00:00"

  test "short lines become non-default instead of crashing":
    # what nginx writes when a client sends garbage, e.g. TLS on port 80
    let junk = """198.51.100.1 - - [13/Sep/2026:10:15:32 +0000] "\x16\x03\x01\x00\xF7\x01" 400 157 "-" "-""""
    let log = parseLogEntry(junk, "")
    check log.nonDefault == junk
    check log.date == ""

  test "a URI with spaces is read whole and the other fields stay in place":
    let log = parseLogEntry("""203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET /a b HTTP/1.1" 404 1 "-" "curl/8.0"""", "")
    check log.httpMethod == "GET"
    check log.requestURI == "/a b"
    check log.statusCode == "404"
    check log.userAgent == "curl/8.0"
    check log.nonDefault == ""

  test "garbage with a user agent of many words is still non-default":
    let junk = """198.51.100.1 - - [13/Sep/2026:10:15:32 +0000] "\x16\x03\x01\x00\xF7\x01" 400 157 "-" "Mozilla/5.0 (X11; Linux x86_64)""""
    let log = parseLogEntry(junk, "")
    check log.nonDefault == junk
    check log.date == ""

  test "a request without a protocol is non-default":
    let line = """203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET /" 400 1 "-" "curl/8.0""""
    check parseLogEntry(line, "").nonDefault == line

  test "a request without a method is non-default":
    let line = """203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] " / HTTP/1.1" 400 1 "-" "curl/8.0""""
    let log = parseLogEntry(line, "")
    check log.nonDefault == line
    # an empty method fails the insert of the whole batch, so nothing else is kept
    check log.remoteIP == ""

  test "a status or size that is not a number is non-default":
    for numbers in ["- 5120", "200 -", "2x0 1", "200 -1", "200 1.5"]:
      let line = """203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET / HTTP/1.1" """ & numbers & """ "-" "curl/8.0""""
      check parseLogEntry(line, "").nonDefault == line

  test "dates are turned into UTC with the offset of the line":
    for (nginxDate, utcDate) in {
      "10/Oct/2026:13:55:36 +0200": "2026-10-10 11:55:36",
      "01/Jan/2027:03:00:00 +0530": "2026-12-31 21:30:00",
      "31/Dec/2026:20:00:00 -0500": "2027-01-01 01:00:00",
      # the clock goes back, so 02:30 comes twice
      "25/Oct/2026:02:30:00 +0200": "2026-10-25 00:30:00",
      "25/Oct/2026:02:30:00 +0100": "2026-10-25 01:30:00",
      # the clock goes forward, so 02:30 does not exist here, but it does in UTC
      "29/Mar/2026:01:59:59 +0100": "2026-03-29 00:59:59",
      "29/Mar/2026:03:00:00 +0200": "2026-03-29 01:00:00",
      "29/Mar/2026:02:30:00 +0000": "2026-03-29 02:30:00",
    }:
      check parseLogEntry("1.1.1.1 - - [" & nginxDate & """] "GET / HTTP/1.1" 200 1 "-" "curl/8.0"""",
          "").date == utcDate

  test "a bad date becomes non-default instead of crashing":
    for date in ["[99/Foo/2026:10:15:32 +0000]", "[13/Sep/2026:10:15:32 0000]",
        "[13/Sep/2026:10:15:32 +02]", "[13/Sep/2026:10:15:32 +]", "[13/Sep/2026:10:15:32 CEST]",
        "[13/Sep/2026:10:15:32 ]", "[13/Sep/2026:10:15:32]", "[13/Sep/2026:10:15:32 +0200"]:
      let bad = "203.0.113.7 - - " & date & """ "GET / HTTP/1.1" 200 1 "-" "curl/8.0""""
      let log = parseLogEntry(bad, "")
      check log.nonDefault == bad
      # or the IP would be counted for a request that is not saved
      check log.remoteIP == ""

  test "empty line":
    check parseLogEntry("", "").nonDefault == ""


suite "isStaticAsset":
  test "served fonts, scripts and styles are skipped":
    check isStaticAsset(Log(requestURI: "/main.css", statusCode: "200"))
    check isStaticAsset(Log(requestURI: "/font.woff2", statusCode: "304"))

  test "the query string is not part of the check":
    check isStaticAsset(Log(requestURI: "/app.js?v=3", statusCode: "200"))
    check not isStaticAsset(Log(requestURI: "/.env?x=.js", statusCode: "200"))

  test "a failed asset is kept, it is likely a bot looking for secrets":
    check not isStaticAsset(Log(requestURI: "/config.js", statusCode: "404"))

  test "other files are kept":
    check not isStaticAsset(Log(requestURI: "/index.html", statusCode: "200"))


suite "readNewLines":
  let path = tempDir / "access.log"
  var file: File

  proc append(path, text: string) =
    let f = open(path, fmAppend)
    f.write(text)
    f.close()

  setup:
    writeFile(path, "")
    file = open(path)

  teardown:
    file.close()

  test "reads only what was added since the last read":
    var offset: int64 = 0
    writeFile(path, "one\ntwo\n")
    check readNewLines(file, offset) == @["one", "two"]
    check offset == 8

    check readNewLines(file, offset).len == 0

    append(path, "three\n")
    check readNewLines(file, offset) == @["three"]

  test "leaves a half written last line for the next read":
    var offset: int64 = 0
    writeFile(path, "one\ntw")
    check readNewLines(file, offset) == @["one"]
    check offset == 4

    append(path, "o\n")
    check readNewLines(file, offset) == @["two"]

  test "reads a big file in chunks":
    var offset: int64 = 0
    writeFile(path, "one\ntwo\nthree\n")
    check readNewLines(file, offset, maxBytes = 9) == @["one", "two"]
    check readNewLines(file, offset, maxBytes = 9) == @["three"]
    check offset == 14

  test "a line longer than a chunk is skipped instead of getting stuck":
    var offset: int64 = 0
    writeFile(path, "0123456789")
    check readNewLines(file, offset, maxBytes = 4).len == 0
    check offset == 4

  test "the longest line nginx or our server writes fits in a chunk":
    # 8 KB for each of these, and 6 KB for a user, which is sent as base64
    let field = "\\xFF".repeat(8192)
    let line = "1.2.3.4 - " & "\\xFF".repeat(6144) & " [18/Nov/2024:10:00:00 +0000] \"GET /" &
        field & " HTTP/1.1\" 404 153 \"" & field & "\" \"" & field & "\""
    var offset: int64 = 0
    writeFile(path, line & "\n")
    check readNewLines(file, offset).len == 1

  test "no complete line yet":
    var offset: int64 = 0
    writeFile(path, "partial")
    check readNewLines(file, offset).len == 0
    check offset == 0

  test "lines written to a log after it was rotated are still read":
    var offset: int64 = 0
    writeFile(path, "one\n")
    check readNewLines(file, offset) == @["one"]

    # nginx keeps writing to the old file until it is told to open the new one
    append(path, "two\n")
    moveFile(path, path & ".1")
    writeFile(path, "new\n")
    append(path & ".1", "three\n")
    check readNewLines(file, offset) == @["two", "three"]
    removeFile(path & ".1")


suite "offsetAfterLastInserted":
  let path = tempDir / "resume.log"
  const
    a = """1.1.1.1 - - [13/Sep/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "curl/8.0""""
    b = """2.2.2.2 - - [13/Sep/2026:10:00:01 +0000] "GET /b HTTP/1.1" 200 1 "-" "curl/8.0""""

  proc offsetIn(content: string, lastLog: Log, lastRead = LastRead()): int64 =
    writeFile(path, content)
    let file = open(path)
    defer: file.close()
    offsetAfterLastInserted(file, lastLog, lastRead)

  test "starts from the beginning when the database is empty":
    check offsetIn(a & "\n" & b & "\n", Log()) == 0

  test "starts right after the last saved log":
    check offsetIn(a & "\n" & b & "\n", parseLogEntry(a, "")) == a.len + 1

  test "same request repeated in one second is matched from the end":
    check offsetIn(a & "\n" & a & "\n" & b & "\n", parseLogEntry(a, "")) == 2 * (a.len + 1)

  test "nothing new":
    check offsetIn(a & "\n", parseLogEntry(a, "")) == a.len + 1

  test "starts from the beginning when the last saved log is not in the file (rotated log)":
    check offsetIn(b & "\n", parseLogEntry(a, "")) == 0

  test "starts after the last line that was read, also when it is a bad one":
    let content = a & "\nbad\n"
    let lastRead = LastRead(offset: content.len, line: "bad")
    check offsetIn(content, parseLogEntry(a, ""), lastRead) == content.len
    check offsetIn(content & "bad\n" & b & "\n", parseLogEntry(a, ""), lastRead) == content.len
    # no good request was ever saved
    check offsetIn("bad\nbad\n", Log(), LastRead(offset: 4, line: "bad")) == 4

  test "looks for the last saved log when another line is at the place of the last read one":
    let lastRead = LastRead(offset: 2 * (a.len + 1), line: a)
    # rotated, and the new log is already longer than the old one was
    check offsetIn(b & "\n" & b & "\n" & b & "\n", parseLogEntry(a, ""), lastRead) == 0
    # truncated, and now shorter
    check offsetIn(b & "\n", parseLogEntry(a, ""), lastRead) == 0
    # the start of the log was cut off, so everything moved up
    check offsetIn(a & "\n" & b & "\n", parseLogEntry(a, ""), lastRead) == a.len + 1


suite "CDN CIDRs file":
  # shape of https://api.cloudflare.com/client/v4/ips
  let apiResponse = parseJson("""{
    "result": {
      "ipv4_cidrs": ["173.245.48.0/20", "103.21.244.0/22"],
      "ipv6_cidrs": ["2400:cb00::/32", "2606:4700::/32"],
      "etag": "38f79d050aa027e3be3865e495dcc9bc"
    },
    "success": true, "errors": [], "messages": []
  }""")

  # shape of https://api.fastly.com/public-ip-list
  let fastlyResponse = parseJson("""{
    "addresses": ["23.235.32.0/20", "151.101.0.0/16"],
    "ipv6_addresses": ["2a04:4e40::/32", "2a04:4e42::/32"]
  }""")

  test "parses the API response":
    let cidrs = parseCidrsResponse(Cloudflare, apiResponse)
    check cidrs.isSome
    check cidrs.get.etag != ""
    check cidrs.get.ipv4.len == 2
    check cidrs.get.ipv6.len == 2

  test "parses the Fastly API response":
    let cidrs = parseCidrsResponse(Fastly, fastlyResponse)
    check cidrs.isSome
    check cidrs.get.ipv4 == @["23.235.32.0/20", "151.101.0.0/16"]
    check cidrs.get.ipv6.len == 2

  test "the etag only changes when the ranges or the CDN change":
    # Fastly has no etag, so we make one. a new order alone must not reload nginx
    let etag = parseCidrsResponse(Fastly, fastlyResponse).get.etag
    let reordered = parseJson("""{
      "addresses": ["151.101.0.0/16", "23.235.32.0/20"],
      "ipv6_addresses": ["2a04:4e42::/32", "2a04:4e40::/32"]
    }""")
    let added = parseJson("""{
      "addresses": ["23.235.32.0/20", "151.101.0.0/16", "199.232.0.0/16"],
      "ipv6_addresses": ["2a04:4e40::/32", "2a04:4e42::/32"]
    }""")
    check parseCidrsResponse(Fastly, reordered).get.etag == etag
    check parseCidrsResponse(Fastly, added).get.etag != etag

    let sameRanges = parseJson("""{"success": true, "result": {
      "ipv4_cidrs": ["23.235.32.0/20", "151.101.0.0/16"],
      "ipv6_cidrs": ["2a04:4e40::/32", "2a04:4e42::/32"]}}""")
    check parseCidrsResponse(Cloudflare, sameRanges).get.etag != etag

  test "rejects failed or incomplete responses":
    check parseCidrsResponse(Cloudflare, parseJson(
        """{"success": false, "result": {"ipv4_cidrs": [], "ipv6_cidrs": []}}""")).isNone
    check parseCidrsResponse(Cloudflare, parseJson(
        """{"success": true, "result": {"ipv4_cidrs": []}}""")).isNone
    check parseCidrsResponse(Cloudflare, parseJson("{}")).isNone
    check parseCidrsResponse(Cloudflare, parseJson(
        """{"success": true, "result": {"ipv4_cidrs": ["1.1.1.0/24"], "ipv6_cidrs": []}}""")).isNone
    check parseCidrsResponse(Fastly, parseJson("{}")).isNone
    check parseCidrsResponse(Fastly, parseJson(
        """{"addresses": ["1.1.1.0/24"], "ipv6_addresses": []}""")).isNone

  test "the real IP header only counts when the CDN sent the request":
    # nothing is trusted before the ranges are fetched
    check visitorIP("23.235.32.9", "203.0.113.7") == "23.235.32.9"

    trustRanges(parseCidrsResponse(Fastly, fastlyResponse).get)
    check visitorIP("23.235.32.9", "203.0.113.7") == "203.0.113.7"
    check visitorIP("23.235.47.255", "203.0.113.7") == "203.0.113.7"
    check visitorIP("2a04:4e42:10::5", "2001:db8::1") == "2001:db8::1"
    # a visitor talking to us directly can't pick their own IP
    check visitorIP("23.235.48.0", "203.0.113.7") == "23.235.48.0"
    check visitorIP("198.51.100.4", "203.0.113.7") == "198.51.100.4"
    check visitorIP("2a04:4e41::5", "2001:db8::1") == "2a04:4e41::5"
    # no header, or not an IP
    check visitorIP("23.235.32.9", "") == "23.235.32.9"
    check visitorIP("23.235.32.9", "evil\"quote") == "23.235.32.9"
    # a Cloudflare response is not a Fastly one
    check parseCidrsResponse(Fastly, apiResponse).isNone

  test "bad ranges from the CDN are dropped, everything else uses what is left":
    let cidrs = parseCidrsResponse(Fastly, parseJson("""{
      "addresses": ["23.235.32.0/40", "nope/20", 42, "2a04:4e40::/32", "23.235.32.9",
          "1.2.3.0/24; deny all"],
      "ipv6_addresses": ["2a04:4e42::/200", "151.101.0.0/16", "2a04:4e43::/32"]}""")).get
    check cidrs.ipv4 == @["23.235.32.9/32"]
    check cidrs.ipv6 == @["2a04:4e43::/32"]

    trustRanges(cidrs)
    check visitorIP("23.235.32.9", "203.0.113.7") == "203.0.113.7"
    check visitorIP("23.235.32.10", "203.0.113.7") == "23.235.32.10"
    check visitorIP("2a04:4e42::5", "2001:db8::1") == "2a04:4e42::5"
    check visitorIP("2a04:4e43::5", "2001:db8::1") == "2001:db8::1"

    let path = tempDir / "nginwho_bad"
    check populateReverseProxyFile(path, cidrs)
    let content = readFile(path)
    check content.count("set_real_ip_from") == 2
    check "set_real_ip_from 23.235.32.9/32;" in content

  test "rejects a response when no valid range is left in one of the lists":
    # an empty list would block all CDN traffic of that IP version
    for (ipv4, ipv6) in [
        ("""["nope/20", "1.2.3.0/40"]""", """["2a04:4e40::/32"]"""),
        ("""["23.235.32.0/20"]""", """["23.235.32.0/20"]"""),
        ("""{"a": "23.235.32.0/20"}""", """["2a04:4e40::/32"]"""),
        (""""23.235.32.0/20"""", """["2a04:4e40::/32"]"""),
        ("null", """["2a04:4e40::/32"]""")]:
      check parseCidrsResponse(Fastly, parseJson(
          "{\"addresses\": " & ipv4 & ", \"ipv6_addresses\": " & ipv6 & "}")).isNone

  test "written file gives back the same etag and CIDRs":
    # the etag decides if nginx gets reloaded, the CIDRs feed nftables
    let path = tempDir / "nginwho"
    let cidrs = parseCidrsResponse(Cloudflare, apiResponse).get
    check populateReverseProxyFile(path, cidrs)

    check getCurrentEtag(path) == cidrs.etag

    let content = readFile(path)
    check "set_real_ip_from 173.245.48.0/20;" in content
    check "real_ip_header CF-Connecting-IP;" in content

  test "the Fastly file trusts Fastly's header":
    let path = tempDir / "nginwho_fastly"
    let cidrs = parseCidrsResponse(Fastly, fastlyResponse).get
    check populateReverseProxyFile(path, cidrs)

    check getCurrentEtag(path) == cidrs.etag

    let content = readFile(path)
    check "# Fastly ranges" in content
    check "set_real_ip_from 151.101.0.0/16;" in content
    check "set_real_ip_from 2a04:4e42::/32;" in content
    check "real_ip_header Fastly-Client-IP;" in content

  test "the file is replaced as a whole, and no temp file is left":
    let path = tempDir / "nginwho_replaced"
    writeFile(path, "old ranges")
    # what a leftover of a crash looks like
    writeFile(path & ".tmp", "half a file that is longer than nothing".repeat(100))
    let old = open(path)
    defer: old.close()

    let cidrs = parseCidrsResponse(Cloudflare, apiResponse).get
    check populateReverseProxyFile(path, cidrs)
    check getCurrentEtag(path) == cidrs.etag
    check "half a file" notin readFile(path)
    check not fileExists(path & ".tmp")
    # whoever has the old file open, like nginx, still sees all of it
    check old.readAll() == "old ranges"

  test "a failed write keeps the old file":
    let path = tempDir / "nginwho_full"
    writeFile(path, "old ranges")
    let cidrs = parseCidrsResponse(Cloudflare, apiResponse).get
    # every write to /dev/full fails like on a full disk
    createSymlink("/dev/full", path & ".tmp")
    check not populateReverseProxyFile(path, cidrs)
    check readFile(path) == "old ranges"
    check not symlinkExists(path & ".tmp")

    # the rename fails, as a folder is in the way
    let folder = tempDir / "nginwho_folder"
    createDir(folder)
    check not populateReverseProxyFile(folder, cidrs)
    check not fileExists(folder & ".tmp")
    # the temp file can't be made
    check not populateReverseProxyFile(tempDir / "missing" / "nginwho", cidrs)

  test "no etag when the file does not exist":
    check getCurrentEtag(tempDir / "missing") == ""

  test "a failed reload leaves a valid file without an etag, so it is tried again":
    # a fake nginx that fails when it is called with the arguments in NGINX_FAILS_ON
    let fakeNginx = tempDir / "bin" / "nginx"
    createDir(fakeNginx.parentDir)
    writeFile(fakeNginx, "#!/bin/sh\n[ \"$*\" != \"$NGINX_FAILS_ON\" ]\n")
    setFilePermissions(fakeNginx, {fpUserRead, fpUserExec})
    let oldPath = getEnv("PATH")
    putEnv("PATH", fakeNginx.parentDir & ":" & oldPath)
    defer: putEnv("PATH", oldPath)

    let path = tempDir / "nginwho_reload"
    let cidrs = parseCidrsResponse(Cloudflare, apiResponse).get

    for failing in ["-t", "-s reload"]:
      putEnv("NGINX_FAILS_ON", failing)
      check not updateNginx(path, cidrs)
      check getCurrentEtag(path) == ""
      check "set_real_ip_from 173.245.48.0/20;" in readFile(path)

    putEnv("NGINX_FAILS_ON", "")
    check updateNginx(path, cidrs)
    check getCurrentEtag(path) == cidrs.etag
