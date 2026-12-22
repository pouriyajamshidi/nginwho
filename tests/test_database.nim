import std/[unittest, times, os]
from std/posix import tzset
from std/strutils import parseInt
from std/strformat import fmt
from db_connector/db_sqlite import DbConn, Row, open, close, exec, getAllRows,
    getValue, sql

from nginx import Log, LastRead, parseLogEntry, readNewLines, offsetAfterLastInserted
from database import TrapHit, getDbConnection, closeDbConnection, createTables, insertLogs,
    getLastRow, getLastRead, getTopIPs, getTopURIs, getTopReferrers, getTopUserAgents,
    getTopUnsuccessfulRequests, getNonDefaults, getTotalRequests, getTotalNonDefaults, getSpan,
    hasOldSchema, insertTrapHit


# a time zone with summer time, UTC+1 and UTC+2, so mixing up local time and UTC shows.
# written out with its rules instead of as Europe/Amsterdam, so it works without tzdata
putEnv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
tzset()

proc newDb(): DbConn =
  result = getDbConnection(":memory:")
  createTables(result)


proc count(db: DbConn, table: string): int =
  db.getValue(sql("SELECT COUNT(*) FROM " & table)).parseInt


proc allLogs(db: DbConn): seq[Row] =
  ## Joins the nginwho table back into full logs, in insert order
  db.getAllRows(sql"""
    SELECT datetime(n.date, 'unixepoch'), ri.remote_ip, hm.http_method, ru.request_uri, n.status_code,
           n.response_size, IFNULL(r.referrer, ''), ua.user_agent
    FROM nginwho n
    JOIN remote_ips ri ON n.remote_ip_id = ri.id
    JOIN http_methods hm ON n.http_method_id = hm.id
    JOIN request_uris ru ON n.request_uri_id = ru.id
    LEFT JOIN referrers r ON n.referrer_id = r.id
    JOIN user_agents ua ON n.user_agent_id = ua.id
    ORDER BY n.id
  """)


proc log(ip = "1.1.1.1", uri = "/", status = "200",
    date = "2026-09-13 10:00:00", referrer = "", userAgent = "curl/8.0"): Log =
  Log(date: date, remoteIP: ip, httpMethod: "GET", requestURI: uri, statusCode: status,
      responseSize: "10", referrer: referrer, userAgent: userAgent)


proc oldDb(isV2: bool): DbConn =
  ## A database with the tables of v2.4.1, or of 3.0.0 before its release, when dates were
  ## already in the nginwho table
  result = getDbConnection(":memory:")
  for column in ["date", "remote_ip", "http_method", "request_uri", "status_code",
      "response_size", "referrer", "user_agent", "non_default", "remote_user", "authenticated_user"]:
    if column == "date" and not isV2:
      continue
    result.exec(sql(fmt"""CREATE TABLE {column}s
      (id INTEGER PRIMARY KEY, {column} TEXT UNIQUE NOT NULL, count INTEGER NOT NULL DEFAULT 1)"""))

  let dateColumn = if isV2: "date_id" else: "date"
  let dateKey = if isV2: "FOREIGN KEY (date_id) REFERENCES dates(id)," else: ""
  result.exec(sql(fmt"""CREATE TABLE nginwho
    (
      id INTEGER PRIMARY KEY,
      {dateColumn} INTEGER NOT NULL,
      remote_ip_id INTEGER NOT NULL,
      http_method_id INTEGER NOT NULL,
      request_uri_id INTEGER NOT NULL,
      status_code_id INTEGER NOT NULL,
      response_size_id INTEGER NOT NULL,
      referrer_id INTEGER,
      user_agent_id INTEGER NOT NULL,
      remote_user_id INTEGER,
      authenticated_user_id INTEGER,
      {dateKey}
      FOREIGN KEY (remote_ip_id) REFERENCES remote_ips(id),
      FOREIGN KEY (http_method_id) REFERENCES http_methods(id),
      FOREIGN KEY (request_uri_id) REFERENCES request_uris(id),
      FOREIGN KEY (status_code_id) REFERENCES status_codes(id),
      FOREIGN KEY (response_size_id) REFERENCES response_sizes(id),
      FOREIGN KEY (referrer_id) REFERENCES referrers(id),
      FOREIGN KEY (user_agent_id) REFERENCES user_agents(id),
      FOREIGN KEY (remote_user_id) REFERENCES remote_users(id),
      FOREIGN KEY (authenticated_user_id) REFERENCES authenticated_users(id)
    )"""))
  result.exec(sql(fmt"CREATE INDEX idx_nginwho_date ON nginwho({dateColumn})"))

  if not isV2:
    result.exec(sql"""CREATE TABLE trap_hits
      (
        id INTEGER PRIMARY KEY,
        date INTEGER NOT NULL,
        remote_ip TEXT NOT NULL,
        http_method TEXT NOT NULL,
        request_uri TEXT NOT NULL,
        user_agent TEXT NOT NULL,
        trap TEXT NOT NULL,
        tactic TEXT NOT NULL,
        bytes_sent INTEGER NOT NULL,
        seconds INTEGER NOT NULL,
        detail TEXT,
        body TEXT
      )""")

  if isV2:
    result.exec(sql"INSERT INTO dates (id, date) VALUES (7, '2026-09-13 10:00:05'), (8, '2026-09-13 10:00:06')")
  result.exec(sql"INSERT INTO remote_ips VALUES (1, '1.1.1.1', 2), (2, '2.2.2.2', 1)")
  result.exec(sql"INSERT INTO http_methods VALUES (1, 'GET', 3)")
  result.exec(sql"INSERT INTO request_uris VALUES (1, '/a', 1), (2, '/b', 2)")
  # v2 saved text like this for URIs with spaces in them
  result.exec(sql"""INSERT INTO status_codes VALUES (4, '200', 1), (5, '404', 1), (6, '"-"', 1)""")
  result.exec(sql"""INSERT INTO response_sizes VALUES (1, '5120', 1), (2, '0', 1), (3, '"Mozilla/5.0', 1)""")
  result.exec(sql"INSERT INTO referrers VALUES (1, 'https://x.com', 1)")
  result.exec(sql"INSERT INTO user_agents VALUES (1, 'curl/8.0', 3)")

  # 1789293605 is 2026-09-13 10:00:05
  let (first, second) = if isV2: (7, 8) else: (1789293605, 1789293606)
  result.exec(sql(fmt"""INSERT INTO nginwho VALUES
    (3, {first}, 1, 1, 1, 4, 1, 1, 1, NULL, NULL),
    (5, {second}, 2, 1, 2, 5, 2, NULL, 1, NULL, NULL),
    (9, {first}, 1, 1, 2, 6, 3, NULL, 1, NULL, NULL)"""))


suite "database":
  test "a saved log reads back with every field in the right column":
    let db = newDb()
    let line = """203.0.113.7 - - [13/Sep/2026:10:15:32 +0000] "GET /blog HTTP/1.1" 404 5120 "https://example.com" "Mozilla/5.0 Firefox/130.0""""
    check insertLogs(db, @[parseLogEntry(line, "")])

    check db.allLogs() == @[@["2026-09-13 10:15:32", "203.0.113.7", "GET", "/blog", "404",
        "5120", "https://example.com", "Mozilla/5.0 Firefox/130.0"]]

  test "logs without a referrer are saved":
    let db = newDb()
    check insertLogs(db, @[log(referrer = "")])
    check db.count("nginwho") == 1
    check db.count("referrers") == 0

  test "counts add up across inserts":
    let db = newDb()
    check insertLogs(db, @[log(ip = "1.1.1.1"), log(ip = "1.1.1.1"), log(ip = "2.2.2.2")])
    check insertLogs(db, @[log(ip = "1.1.1.1")])

    check db.count("nginwho") == 4
    check db.getTopIPs(10) == @[@["1.1.1.1", "3"], @["2.2.2.2", "1"]]

  test "createTables on an existing database keeps the data":
    let db = newDb()
    check insertLogs(db, @[log()])
    createTables(db)
    check db.count("nginwho") == 1

  test "non-default logs are counted but not added to the nginwho table":
    let db = newDb()
    check insertLogs(db, @[Log(nonDefault: "garbage"), Log(nonDefault: "garbage"), log()])
    check db.count("nginwho") == 1
    check db.getNonDefaults(10) == @[@["garbage", "2"]]

  test "getLastRow returns the last saved log":
    let db = newDb()
    check db.getLastRow() == Log()

    check insertLogs(db, @[log(uri = "/first"),
        log(uri = "/last", date = "2026-09-13 10:00:05")])
    let last = db.getLastRow()
    check last.requestURI == "/last"
    check last.date == "2026-09-13 10:00:05"

  test "restarting on the same log file saves every line only once":
    let db = newDb()
    let path = getTempDir() / "nginwho_test_restart.log"
    const
      a = """1.1.1.1 - - [13/Sep/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "curl/8.0"""" & "\n"
      b = """2.2.2.2 - - [13/Sep/2026:10:00:01 +0000] "GET /b HTTP/1.1" 200 1 "-" "curl/8.0"""" & "\n"
      c = """3.3.3.3 - - [14/Sep/2026:10:00:00 +0000] "GET /c HTTP/1.1" 200 1 "-" "curl/8.0"""" & "\n"

    proc restart() =
      ## Reads the log like nginwho does right after it starts
      let file = open(path)
      defer: file.close()
      var offset = offsetAfterLastInserted(file, db.getLastRow(), db.getLastRead())
      let lines = readNewLines(file, offset)
      var logs: seq[Log]
      for line in lines:
        logs.add(parseLogEntry(line, ""))
      if logs.len > 0:
        check insertLogs(db, logs, LastRead(offset: offset, line: lines[^1]))

    proc saved(): (int, int) =
      (db.count("nginwho"), db.getTotalNonDefaults())

    # only bad lines, no good request was saved yet
    writeFile(path, "bad\nbad\n")
    restart()
    restart()
    check saved() == (0, 2)

    # lines written while nginwho was not running
    writeFile(path, "bad\nbad\n" & a & a & "bad\n")
    restart()
    restart()
    check saved() == (2, 3)

    writeFile(path, "bad\nbad\n" & a & a & "bad\n" & "bad\n" & b)
    restart()
    restart()
    check saved() == (3, 4)

    # rotated while nginwho was not running
    writeFile(path, c & "bad\n")
    restart()
    restart()
    check saved() == (4, 5)

    # a database from an older version does not know how far the log was read, so the bad
    # line after the last good request is counted again, but only the first time
    db.exec(sql"DROP TABLE last_read")
    createTables(db)
    restart()
    restart()
    check saved() == (4, 6)

  test "a failed insert rolls back and the database keeps working":
    let db = newDb()
    # a log without a URI breaks the NOT NULL constraint of the nginwho table
    check not insertLogs(db, @[log(uri = "/lost"), log(uri = "")])
    check db.count("nginwho") == 0
    check db.count("request_uris") == 0

    check insertLogs(db, @[log(uri = "/ok")], LastRead(offset: 4, line: "bad"))
    check db.count("nginwho") == 1
    # how far the log was read is only saved together with the logs
    check not insertLogs(db, @[log(uri = "")], LastRead(offset: 8, line: "bad"))
    check db.getLastRead() == LastRead(offset: 4, line: "bad")

  test "a request with an empty user agent does not lose the other logs":
    let db = newDb()
    check insertLogs(db, @[
      parseLogEntry("""1.1.1.1 - - [13/Sep/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "curl/8.0"""", ""),
      parseLogEntry("""2.2.2.2 - - [13/Sep/2026:10:00:01 +0000] "GET /b HTTP/1.1" 200 1 "-" """"", ""),
    ])
    check db.count("nginwho") == 2

  test "a request for a URI of only slashes does not lose the other logs":
    let db = newDb()
    check insertLogs(db, @[
      parseLogEntry("""1.1.1.1 - - [13/Sep/2026:10:00:00 +0000] "GET /a HTTP/1.1" 200 1 "-" "curl/8.0"""", ""),
      parseLogEntry("""2.2.2.2 - - [13/Sep/2026:10:00:01 +0000] "GET // HTTP/1.1" 200 1 "-" "curl/8.0"""", ""),
    ])
    check db.count("nginwho") == 2

  test "top lists are ordered and limited":
    let db = newDb()
    check insertLogs(db, @[log(uri = "/a"), log(uri = "/b"), log(uri = "/b"),
        log(uri = "/c"), log(uri = "/c"), log(uri = "/c")])
    check db.getTopURIs(2) == @[@["/c", "3"], @["/b", "2"]]

    check insertLogs(db, @[log(referrer = "https://x.com"), log(referrer = "https://y.com"),
        log(referrer = "https://y.com")])
    check db.getTopReferrers(1) == @[@["https://y.com", "2"]]

    check insertLogs(db, @[log(userAgent = "bot/1.0"), log(userAgent = "bot/1.0")])
    check db.getTopUserAgents(2) == @[@["curl/8.0", "9"], @["bot/1.0", "2"]]

  test "top unsuccessful requests only has recent failed GET requests":
    let db = newDb()
    let today = now().utc.format("yyyy-MM-dd HH:mm:ss")
    check insertLogs(db, @[
      log(uri = "/missing", status = "404", date = today),
      log(uri = "/missing", status = "404", date = today),
      log(uri = "/missing", status = "404", date = today, userAgent = "bot/1.0"),
      log(uri = "/broken", status = "500", date = today),
      log(uri = "/fine", status = "200", date = today),
      log(uri = "/moved", status = "301", date = today),
      log(uri = "/old", status = "404", date = "2020-01-01 00:00:00"),
    ])
    let lastMonth = (now().utc - 30.days).format("yyyy-MM-dd HH:mm:ss")
    check db.getTopUnsuccessfulRequests(10, lastMonth) == @[
      @["404", "/missing", "curl/8.0", "2"],
      @["404", "/missing", "bot/1.0", "1"],
      @["500", "/broken", "curl/8.0", "1"],
    ]
    # no `since` means all time, so the old 404 shows up too
    check db.getTopUnsuccessfulRequests(10).len == 4

  test "empty tables give empty results":
    let db = newDb()
    check db.getTopIPs(3).len == 0
    check db.getTopIPs(3, "2026-09-13 00:00:00").len == 0
    check db.getTopUnsuccessfulRequests(3).len == 0
    check db.getTotalRequests() == 0
    check db.getTotalNonDefaults() == 0

  test "time window only counts logs from that date on":
    let db = newDb()
    check insertLogs(db, @[
      log(ip = "1.1.1.1", referrer = "https://old.com", date = "2026-08-01 10:00:00"),
      log(ip = "1.1.1.1", referrer = "https://old.com", date = "2026-08-01 10:00:01"),
      log(ip = "1.1.1.1", referrer = "https://old.com", date = "2026-08-01 10:00:02"),
      log(ip = "2.2.2.2", uri = "/new", referrer = "https://new.com", date = "2026-09-13 10:00:00"),
      log(ip = "2.2.2.2", uri = "/new", date = "2026-09-13 10:00:00"),
      log(ip = "1.1.1.1", uri = "/new", date = "2026-09-13 11:00:00"),
    ])
    const since = "2026-09-13 00:00:00"

    check db.getTopIPs(10) == @[@["1.1.1.1", "4"], @["2.2.2.2", "2"]]
    check db.getTopIPs(10, since) == @[@["2.2.2.2", "2"], @["1.1.1.1", "1"]]
    check db.getTopURIs(10, since) == @[@["/new", "3"]]
    check db.getTopReferrers(10, since) == @[@["https://new.com", "1"]]
    check db.getTopUserAgents(10, since) == @[@["curl/8.0", "3"]]
    check db.getTotalRequests() == 6
    check db.getTotalRequests(since) == 3

  test "totals count every row and give the first and last date in local time":
    let db = newDb()
    check db.getSpan("nginwho") == (0, "", "")
    check db.getSpan("trap_hits") == (0, "", "")

    check insertLogs(db, @[log(date = "2026-09-13 10:00:00"), log(date = "2024-11-01 08:30:00"),
        log(date = "2026-09-26 23:59:59")])
    discard db.insertTrapHit(TrapHit(date: "2026-09-20 12:00:00", remoteIP: "9.9.9.9",
        httpMethod: "GET", requestURI: "/.env", userAgent: "bot", trap: "env", tactic: "drip"))

    check db.getSpan("nginwho") == (3, "2024-11-01 09:30:00", "2026-09-27 01:59:59")
    check db.getSpan("trap_hits") == (1, "2026-09-20 14:00:00", "2026-09-20 14:00:00")

  test "the date index exists":
    check newDb().getValue(sql"SELECT 1 FROM sqlite_master WHERE name = 'idx_nginwho_date'") == "1"
    check not newDb().hasOldSchema()

  test "old databases are upgraded without losing logs":
    # v2 kept dates in their own table, 3.0.0 before its release only status codes and sizes
    for isV2 in [true, false]:
      let db = oldDb(isV2)
      check db.hasOldSchema()

      createTables(db)
      check not db.hasOldSchema()
      # they were saved in local time
      check db.allLogs() == @[
        @["2026-09-13 08:00:05", "1.1.1.1", "GET", "/a", "200", "5120", "https://x.com", "curl/8.0"],
        @["2026-09-13 08:00:06", "2.2.2.2", "GET", "/b", "404", "0", "", "curl/8.0"],
        # text that was saved as a status or size
        @["2026-09-13 08:00:05", "1.1.1.1", "GET", "/b", "0", "0", "", "curl/8.0"],
      ]
      check db.getAllRows(sql"SELECT id FROM nginwho ORDER BY id") == @[@["3"], @["5"], @["9"]]
      check db.getValue(sql"SELECT DISTINCT typeof(date) || typeof(status_code) || typeof(response_size) FROM nginwho") ==
          "integerintegerinteger"
      check db.getAllRows(sql"PRAGMA foreign_key_check").len == 0
      check db.count("sqlite_master WHERE name IN ('dates', 'status_codes', 'response_sizes', 'nginwho_new')") == 0
      check db.count("sqlite_master WHERE name = 'idx_nginwho_date'") == 1
      check db.getTopUnsuccessfulRequests(10) == @[@["0", "/b", "curl/8.0", "1"], @["404", "/b", "curl/8.0", "1"]]

      # new logs go in after the old ones, and a second start changes nothing
      check insertLogs(db, @[log(ip = "1.1.1.1", uri = "/new")])
      createTables(db)
      check db.count("nginwho") == 4
      check db.getLastRow().requestURI == "/new"
      check db.getTopIPs(1) == @[@["1.1.1.1", "3"]]

  test "dates saved in local time are turned into UTC, and only once":
    const localToUtc = [
      ("2026-01-15 12:00:00", "2026-01-15 11:00:00"),
      ("2026-07-15 12:00:00", "2026-07-15 10:00:00"),
      # the last second before the clock goes forward and the first one after
      ("2026-03-29 01:59:59", "2026-03-29 00:59:59"),
      ("2026-03-29 03:00:00", "2026-03-29 01:00:00"),
      # around the hour that comes twice when the clock goes back
      ("2026-10-25 01:59:59", "2026-10-24 23:59:59"),
      ("2026-10-25 03:00:00", "2026-10-25 02:00:00"),
    ]
    for isV2 in [true, false]:
      let db = oldDb(isV2)
      db.exec(sql"DELETE FROM nginwho")
      for (local, _) in localToUtc:
        # v2 had no trap
        if isV2:
          db.exec(sql"INSERT INTO dates (date) VALUES (?)", local)
        else:
          check db.insertTrapHit(TrapHit(date: local, remoteIP: "9.9.9.9")) > 0
        let date = if isV2: "last_insert_rowid()" else: fmt"CAST(strftime('%s', '{local}') AS INTEGER)"
        db.exec(sql(fmt"INSERT INTO nginwho VALUES (NULL, {date}, 1, 1, 1, 4, 1, 1, 1, NULL, NULL)"))
      check db.hasOldSchema()

      for _ in 1 .. 2:
        createTables(db)
        check not db.hasOldSchema()
        let trapDates = db.getAllRows(sql"SELECT datetime(date, 'unixepoch') FROM trap_hits ORDER BY id")
        check trapDates.len == (if isV2: 0 else: localToUtc.len)
        for i, (_, utcDate) in localToUtc:
          check db.allLogs()[i][0] == utcDate
          if not isV2:
            check trapDates[i][0] == utcDate

      # the report still shows the local time
      check db.getSpan("nginwho") == (6, "2026-01-15 12:00:00", "2026-10-25 03:00:00")

  test "the last log is still found in the log file after its date is turned into UTC":
    let path = getTempDir() / "nginwho_test_upgrade.log"
    writeFile(path, """1.1.1.1 - - [13/Sep/2026:10:00:05 +0200] "GET /b HTTP/1.1" 200 1 "-" "curl/8.0"""" & "\n")
    for isV2 in [true, false]:
      let db = oldDb(isV2)
      createTables(db)

      let file = open(path)
      defer: file.close()
      # not 0, or the whole log is counted again
      check offsetAfterLastInserted(file, db.getLastRow(), LastRead()) == file.getFileSize()

  test "a database file uses WAL and enforces foreign keys":
    let path = getTempDir() / "nginwho_test_wal.db"
    removeFile(path)
    let db = getDbConnection(path)
    defer:
      closeDbConnection(db)
      removeFile(path)

    createTables(db)
    check insertLogs(db, @[log()])
    check db.count("nginwho") == 1
    check db.getValue(sql"PRAGMA journal_mode") == "wal"
    check db.getValue(sql"PRAGMA foreign_keys") == "1"
    check getFilePermissions(path) == {fpUserRead, fpUserWrite}
