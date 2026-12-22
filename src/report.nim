import std/times
from std/terminal import setForegroundColor, resetAttributes, styledWrite,
    styledWriteLine, styleBright, styleUnderscore, fgYellow, fgCyan, fgRed, fgGreen
from std/strformat import fmt
from std/strutils import parseInt, repeat, strip, insertSep, align, alignLeft,
    formatFloat, ffDecimal, toHex, continuesWith
from std/unicode import Rune, runeAt, runeLen, runeSubStr, `$`
from std/os import fileExists
from db_connector/db_sqlite import DbConn, Row

from nginx import dateFormat
from database import getDbConnection, closeDbConnection, createTables,
    hasOldSchema, getTopIPs, getTopURIs, getTopUnsuccessfulRequests,
        getTopReferrers, getTopUserAgents, getNonDefaults,
    getTotalRequests, getTotalNonDefaults, getSpan,
    getTopTrappedIPs, getTopTraps, getTopTrappedURIs, getTrappedCredentials,
    getTopTrappedBodies, getTopTrappedAgents, getTrapTotals


const
  # long URIs and user agents would break the table
  maxColumnWidth = 50
  barWidth = 20
  # the queries give this column as seconds, showResults turns it into "3h 20m"
  timeWasted = "Time wasted"

type
  Report = object
    name: string
    columns: seq[string]
    query: proc (db: DbConn, num: int, since: string): seq[Row] {.nimcall.}
    allTimeOnly: bool
    isTrap: bool # counts and percentages are against trap hits, not all requests
    maxWidth: int = maxColumnWidth

  TimeWindow = tuple[name: string, duration: Duration]

let reports = [
  Report(name: "Top IP addresses", columns: @["IP address"], query: getTopIPs),
  Report(name: "Top URIs", columns: @["URI"], query: getTopURIs),
  Report(name: "Top unsuccessful requests", columns: @["Status", "URI",
      "User agent"], query: getTopUnsuccessfulRequests),
  Report(name: "Top referrers", columns: @["Referrer"], query: getTopReferrers),
  Report(name: "Top user agents", columns: @["User agent"],
      query: getTopUserAgents),
  # non-default logs are saved without a date
  Report(name: "Top non-defaults", columns: @["Log line"],
      query: getNonDefaults, allTimeOnly: true),
  # trap reports: who probed us and what we did to them
  Report(name: "Trap: top attackers", columns: @["IP address", timeWasted,
      "User agents"], query: getTopTrappedIPs, isTrap: true),
  Report(name: "Trap: what they wanted", columns: @["Target", "Tactic",
      timeWasted], query: getTopTraps, isTrap: true),
  Report(name: "Trap: top probed paths", columns: @["URI", "Target"],
      query: getTopTrappedURIs, isTrap: true),
  Report(name: "Trap: credentials tried", columns: @["IP address",
      "Credentials"], query: getTrappedCredentials, isTrap: true),
  Report(name: "Trap: what they sent", columns: @["Sent", "URI"],
      query: getTopTrappedBodies, isTrap: true, maxWidth: 80),
  # wide, as the name of a bot is often at the end of its user agent
  Report(name: "Trap: top user agents", columns: @["User agent", "IPs"],
      query: getTopTrappedAgents, isTrap: true, maxWidth: 150),
]

# a zero duration means all time
let timeWindows: array[4, TimeWindow] = [
  ("last 24 hours", initDuration(days = 1)),
  ("last 7 days", initDuration(days = 7)),
  ("last 30 days", initDuration(days = 30)),
  ("all time", DurationZero),
]


proc printRed(message: string) =
  stdout.styledWriteLine(fgRed, message)


proc ask(question: string): string =
  stdout.styledWrite(fgCyan, question)
  stdout.flushFile()
  # treat Ctrl+D the same as quitting
  try:
    return stdin.readLine().strip()
  except IOError:
    return "q"


proc askNumber(question: string, max: int): int =
  ## Returns a number from 1 to `max`, or 0 to go back
  while true:
    let answer = ask(question)
    if answer == "q":
      return 0

    try:
      let num = parseInt(answer)
      if num >= 1 and num <= max:
        return num
    except ValueError:
      discard

    printRed(fmt"Pick a number from 1 to {max}, or q to go back")


proc printMenu(lines: seq[string]) =
  ## Prints menu lines in yellow so every menu looks the same
  setForegroundColor(fgYellow, true)
  echo()
  for line in lines:
    echo("  ", line)
  echo()
  stdout.resetAttributes()


proc showMenu(window: TimeWindow) =
  var lines: seq[string]
  for i, report in reports:
    let note = if report.allTimeOnly: " (all time)" else: ""
    lines.add(fmt"{i + 1}) {report.name}{note}")

  lines.add("t) Database totals (all time)")
  lines.add(fmt"w) Change time window (now: {window.name})")
  lines.add("q) Quit")
  printMenu(lines)


proc chooseTimeWindow(current: int): int =
  var lines: seq[string]
  for i, window in timeWindows:
    lines.add(fmt"{i + 1}) {window.name}")
  printMenu(lines)

  let choice = askNumber("Select a time window (q to keep the current one): ",
      timeWindows.len)
  if choice == 0:
    return current
  return choice - 1


proc since*(window: TimeWindow): string =
  ## Returns the date the time window starts at, in UTC like the saved dates
  if window.duration == DurationZero:
    return ""
  return (now() - window.duration).utc.format(dateFormat)


proc isSafe(rune: Rune): bool =
  ## False for control characters and for numbers that are not a character at all
  let code = int(rune)
  let isControl = code < 0x20 or code in 0x7f .. 0x9f
  let isCharacter = code <= 0x10ffff and code notin 0xd800 .. 0xdfff
  return isCharacter and not isControl


proc printable*(text: string): string =
  ## Bots choose what gets saved and logged, like the passwords they try. Escape codes in it
  ## must not reach the terminal, and neither must broken UTF-8, as some terminals
  ## read a lone \x9B as the start of an escape code
  var i = 0
  while i < text.len:
    let rune = text.runeAt(i)
    let character = $rune
    # runeAt does not complain about broken UTF-8, it returns some other character.
    # Only good UTF-8 gives the same bytes when written again
    if isSafe(rune) and text.continuesWith(character, i):
      result.add(character)
      i += character.len
    else:
      # one byte at a time, the bytes after a broken one can be fine
      result.add("\\x" & toHex(ord(text[i]), 2))
      inc(i)


proc fit(text: string, width: int): string =
  ## Cuts `text` to `width` characters and pads it to exactly that width
  if runeLen(text) > width:
    return runeSubStr(text, 0, width - 1) & "…"
  return text & " ".repeat(width - runeLen(text))


proc formatTable*(columns: seq[string], rows: seq[Row], total: int,
    countHeader = "Requests", maxWidth = maxColumnWidth): tuple[header: string, lines: seq[tuple[text, bar: string]]] =
  ## Returns the header and one line per row. The bar is on its own, so it can get a color.
  ## Every row has one value per column and then its count
  var rows = rows
  for row in rows.mitems:
    for value in row.mitems:
      value = printable(value)

  var widths: seq[int]
  for i, column in columns:
    var width = runeLen(column)
    for row in rows:
      width = max(width, runeLen(row[i]))
    widths.add(min(width, maxWidth))

  var counts: seq[int]
  for row in rows:
    counts.add(parseInt(row[^1]))

  let topCount = max(counts & @[1])
  let countWidth = max(countHeader.len, len(insertSep($topCount, ',')))
  let numberWidth = len($rows.len)

  result.header = align("#", numberWidth)
  for i, column in columns:
    result.header &= "  " & fit(column, widths[i])
  result.header &= "  " & align(countHeader, countWidth) & "  " & align("%", 6)

  for n, row in rows:
    var text = align($(n + 1), numberWidth)
    for i in 0 ..< columns.len:
      text &= "  " & fit(row[i], widths[i])

    let percent = if total > 0: counts[n] / total * 100 else: 0.0
    text &= "  " & align(insertSep($counts[n], ','), countWidth) &
        "  " & align(percent.formatFloat(ffDecimal, 1) & "%", 6) & "  "
    let bar = "█".repeat(max(1, counts[n] * barWidth div topCount))
    result.lines.add((text, bar))


proc formatSeconds*(seconds: int): string =
  ## "3h 20m", "12m" or "45s", so the time columns read at a glance
  if seconds >= 3600:
    return fmt"{seconds div 3600}h {seconds mod 3600 div 60}m"
  if seconds >= 60:
    return fmt"{seconds div 60}m"
  return fmt"{seconds}s"


proc showResults(db: DbConn, report: Report, num: int, window: TimeWindow) =
  # worked out once, so the rows and the totals cover the same time
  let start = since(window)
  var rows = report.query(db, num, start)
  let timeColumn = report.columns.find(timeWasted)
  if timeColumn >= 0:
    for row in rows.mitems:
      row[timeColumn] = formatSeconds(parseInt(row[timeColumn]))

  let windowName = if report.allTimeOnly: "all time" else: window.name
  let trapTotals = if report.isTrap: getTrapTotals(db, start) else: (0, 0, 0)
  let total =
    if report.isTrap: trapTotals.hits
    elif report.allTimeOnly: getTotalNonDefaults(db)
    else: getTotalRequests(db, start)

  let unit =
    if report.isTrap: fmt"trap hits, {formatSeconds(trapTotals.seconds)} of bot time wasted"
    else: "requests"

  echo()
  stdout.styledWriteLine(fgGreen, styleBright,
      fmt"{report.name}, {windowName} ({insertSep($total, ',')} {unit})")
  echo()

  if rows.len == 0:
    printRed("  No records found")
    return

  let countHeader = if report.isTrap: "Hits" else: "Requests"
  let (header, lines) = formatTable(report.columns, rows, total, countHeader, report.maxWidth)
  stdout.styledWriteLine(styleBright, styleUnderscore, "  ", header)
  for (text, bar) in lines:
    stdout.styledWriteLine("  ", text, fgGreen, bar)


proc formatTotals*(totals: seq[tuple[name, value, first,
    last: string]]): seq[string] =
  ## Returns one line per total, with the dates of the first and last entry when there are any
  var nameWidth, valueWidth: int
  for total in totals:
    nameWidth = max(nameWidth, total.name.len)
    valueWidth = max(valueWidth, total.value.len)

  for total in totals:
    var line = alignLeft(total.name, nameWidth) & "  " & align(total.value, valueWidth)
    if total.first != "":
      line &= fmt"  {total.first} to {total.last}"
    result.add(line)


proc showTotals(db: DbConn) =
  let requests = getSpan(db, "nginwho")
  let trapHits = getSpan(db, "trap_hits")
  # non-default logs are saved without a date
  let lines = formatTotals(@[
    ("Requests", insertSep($requests.count, ','), requests.first, requests.last),
    ("Non-default logs", insertSep($getTotalNonDefaults(db), ','), "", ""),
    ("Trap hits", insertSep($trapHits.count, ','), trapHits.first, trapHits.last),
    ("Bot time wasted", formatSeconds(getTrapTotals(db).seconds), "", ""),
  ])

  echo()
  stdout.styledWriteLine(fgGreen, styleBright, "Database totals, all time")
  echo()
  for line in lines:
    echo("  ", line)


proc report*(dbPath: string) =
  ## Raises IOError when the database is missing
  # opening a missing database creates an empty one and every query fails
  if not fileExists(dbPath):
    raise newException(IOError, fmt"Database not found at {dbPath}")

  let db = getDbConnection(dbPath)
  defer: closeDbConnection(db)

  # databases from older versions have other tables, the queries only know the new ones
  if hasOldSchema(db):
    echo("Upgrading the database, this can take a while on big databases...")
    createTables(db)

  var window = 2 # last 30 days

  while true:
    showMenu(timeWindows[window])

    let choice = ask("Select an option: ")

    if choice == "q":
      break

    if choice == "w":
      window = chooseTimeWindow(window)
      continue

    if choice == "t":
      showTotals(db)
      continue

    let option = try: parseInt(choice) except ValueError: 0
    if option < 1 or option > reports.len:
      printRed("Pick an option from the menu")
      continue

    let num = askNumber("Number of records to show: ", high(int32))
    if num == 0:
      continue

    showResults(db, reports[option - 1], num, timeWindows[window])

  stdout.resetAttributes()
