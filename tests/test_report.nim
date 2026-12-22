import std/unittest
from std/times import initDuration, now, utc, hours, format, `-`
from std/os import putEnv
from std/posix import tzset
from std/strutils import repeat, startsWith

from nginx import Log, dateFormat
from database import getDbConnection, createTables, insertLogs, getTopURIs
from report import formatTable, formatTotals, formatSeconds, since

# a time zone with summer time, UTC+1 and UTC+2, so mixing up local time and UTC shows.
# written out with its rules instead of as Europe/Amsterdam, so it works without tzdata
putEnv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
tzset()


suite "report table":
  test "columns line up and counts get separators":
    let (header, lines) = formatTable(@["URI"], @[@["/a", "12000"], @["/longer", "3000"]], 20000)
    check header == "#  URI      Requests       %"
    check lines == @[
      ("1  /a         12,000   60.0%  ", "████████████████████"),
      ("2  /longer     3,000   15.0%  ", "█████"),
    ]

  test "long values are cut so the table stays readable":
    let lines = formatTable(@["User agent"], @[@["x".repeat(80), "1"]], 1).lines
    check lines[0].text == "1  " & "x".repeat(49) & "…  " & "       1  100.0%  "
    check lines[0].bar == "█".repeat(20)

  test "a report can have wider columns":
    let lines = formatTable(@["Sent"], @[@["x".repeat(99), "1"]], 1, maxWidth = 80).lines
    check lines[0].text.startsWith("1  " & "x".repeat(79) & "…  ")

  test "non-ASCII values line up":
    let lines = formatTable(@["URI", "Status"],
        @[@["/café", "404", "2"], @["/ab", "500", "1"]], 3).lines
    check lines[0].text.startsWith("1  /café  404     ")
    check lines[1].text.startsWith("2  /ab    500     ")

  test "escape codes saved by bots do not reach the terminal":
    let lines = formatTable(@["Tried"], @[@["a\x1b[2Jb", "1"]], 1).lines
    check lines[0].text.startsWith("1  a\\x1B[2Jb")

  test "control characters are shown as the bytes that were sent":
    for (sent, shown) in {
      "\0\t\n\x1f\x7f": r"\x00\x09\x0A\x1F\x7F",
      "a\xc2\x9b2Jb": r"a\xC2\x9B2Jb",
      "\xc2\x80 \xc2\x9f": r"\xC2\x80 \xC2\x9F",
    }:
      check formatTable(@["Tried"], @[@[sent, "1"]], 1).lines[0].text.startsWith("1  " & shown & "  ")

  test "broken UTF-8 is shown as bytes":
    for (sent, shown) in {
      # bytes that only belong inside or never belong in a character
      "a\x9b2Jb": r"a\x9B2Jb",
      "\xfe\xff": r"\xFE\xFF",
      # cut short, at the end and before other text
      "a\xc3": r"a\xC3",
      "a\xe2\x80": r"a\xE2\x80",
      "a\xf0\x9f\x98": r"a\xF0\x9F\x98",
      "\xc3b\xe2\x80b\xf0\x9f\x98é": r"\xC3b\xE2\x80b\xF0\x9F\x98é",
      # ESC written with more bytes than it needs
      "\xc0\x9b": r"\xC0\x9B",
      "\xe0\x80\x9b": r"\xE0\x80\x9B",
      "\xf0\x80\x80\x9b": r"\xF0\x80\x80\x9B",
      # first and last surrogate
      "\xed\xa0\x80\xed\xbf\xbf": r"\xED\xA0\x80\xED\xBF\xBF",
      # above U+10FFFF, and the old forms with 5 and 6 bytes
      "\xf4\x90\x80\x80": r"\xF4\x90\x80\x80",
      "\xf8\x88\x80\x80\x80": r"\xF8\x88\x80\x80\x80",
      "\xfd\xbf\xbf\xbf\xbf\xbf": r"\xFD\xBF\xBF\xBF\xBF\xBF",
    }:
      check formatTable(@["Tried"], @[@[sent, "1"]], 1).lines[0].text.startsWith("1  " & shown & "  ")

  test "good UTF-8 stays as it is":
    # the last ones sit right next to the ones that are not allowed
    for text in ["é…😀", "\u00a0", "\ud7ff", "\ue000", "\ufffd", "\u{10ffff}"]:
      check formatTable(@["Tried"], @[@[text, "1"]], 1).lines[0].text.startsWith("1  " & text & "  ")

  test "long values with broken UTF-8 are cut between characters":
    let lines = formatTable(@["Tried"], @[@["\x9b" & "é".repeat(80), "1"]], 1).lines
    check lines[0].text.startsWith(r"1  \x9B" & "é".repeat(45) & "…  ")

  test "totals line up and only show dates when there are some":
    let lines = formatTotals(@[
      ("Requests", "12,345", "2024-11-01 08:30:00", "2026-09-26 23:59:59"),
      ("Non-default logs", "2", "", ""),
      ("Trap hits", "0", "", ""),
      ("Bot time wasted", "3h 20m", "", ""),
    ])
    check lines == @[
      "Requests          12,345  2024-11-01 08:30:00 to 2026-09-26 23:59:59",
      "Non-default logs       2",
      "Trap hits              0",
      "Bot time wasted   3h 20m",
    ]

  test "a time window goes back from now, whatever the time zone":
    let db = getDbConnection(":memory:")
    createTables(db)
    for hoursAgo in [0, 23, 25]:
      let date = (now().utc - hoursAgo.hours).format(dateFormat)
      check insertLogs(db, @[Log(date: date, remoteIP: "1.1.1.1", httpMethod: "GET",
          requestURI: "/" & $hoursAgo, statusCode: "200", responseSize: "1", userAgent: "curl")])
    let start = since(("last 24 hours", initDuration(days = 1)))
    check db.getTopURIs(10, start) == @[@["/0", "1"], @["/23", "1"]]

  test "bot time reads like the trap reports":
    check formatSeconds(45) == "45s"
    check formatSeconds(720) == "12m"
    check formatSeconds(12_000) == "3h 20m"
