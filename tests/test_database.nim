import std/[unittest, times, os]
from std/strutils import parseInt
from db_connector/db_sqlite import DbConn, Row, open, close, exec, getAllRows,
    getValue, sql

from nginx import Log, LastRead, parseLogEntry, readNewLines, offsetAfterLastInserted
from database import TrapHit, getDbConnection, closeDbConnection, createTables, insertLogs,
    getLastRow, getLastRead, getTopIPs, getTopURIs, getTopReferrers, getTopUserAgents,
    getTopUnsuccessfulRequests, getNonDefaults, getTotalRequests, getTotalNonDefaults, getSpan,
    hasOldSchema, insertTrapHit


proc newDb(): DbConn =
  result = getDbConnection(":memory:")
  createTables(result)


proc count(db: DbConn, table: string): int =
  db.getValue(sql("SELECT COUNT(*) FROM " & table)).parseInt


proc allLogs(db: DbConn): seq[Row] =
  ## Joins the nginwho table back into full logs, in insert order
  db.getAllRows(sql"""
    SELECT datetime(n.date, 'unixepoch'), ri.remote_ip, hm.http_method, ru.request_uri, sc.status_code,
           rs.response_size, IFNULL(r.referrer, ''), ua.user_agent
    FROM nginwho n
    JOIN remote_ips ri ON n.remote_ip_id = ri.id
    JOIN http_methods hm ON n.http_method_id = hm.id
    JOIN request_uris ru ON n.request_uri_id = ru.id
    JOIN status_codes sc ON n.status_code_id = sc.id
    JOIN response_sizes rs ON n.response_size_id = rs.id
    LEFT JOIN referrers r ON n.referrer_id = r.id
    JOIN user_agents ua ON n.user_agent_id = ua.id
    ORDER BY n.id
  """)


proc log(ip = "1.1.1.1", uri = "/", status = "200",
    date = "2026-09-13 10:00:00", referrer = "", userAgent = "curl/8.0"): Log =
  Log(date: date, remoteIP: ip, httpMethod: "GET", requestURI: uri, statusCode: status,
      responseSize: "10", referrer: referrer, userAgent: userAgent)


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
    # a log without a status code breaks the NOT NULL constraint of the nginwho table
    check not insertLogs(db, @[log(uri = "/lost"), log(status = "")])
    check db.count("nginwho") == 0
    check db.count("request_uris") == 0

    check insertLogs(db, @[log(uri = "/ok")], LastRead(offset: 4, line: "bad"))
    check db.count("nginwho") == 1
    # how far the log was read is only saved together with the logs
    check not insertLogs(db, @[log(status = "")], LastRead(offset: 8, line: "bad"))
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

  test "totals count every row and give the first and last date":
    let db = newDb()
    check db.getSpan("nginwho") == (0, "", "")
    check db.getSpan("trap_hits") == (0, "", "")

    check insertLogs(db, @[log(date = "2026-09-13 10:00:00"), log(date = "2024-11-01 08:30:00"),
        log(date = "2026-09-26 23:59:59")])
    discard db.insertTrapHit(TrapHit(date: "2026-09-20 12:00:00", remoteIP: "9.9.9.9",
        httpMethod: "GET", requestURI: "/.env", userAgent: "bot", trap: "env", tactic: "drip"))

    check db.getSpan("nginwho") == (3, "2024-11-01 08:30:00", "2026-09-26 23:59:59")
    check db.getSpan("trap_hits") == (1, "2026-09-20 12:00:00", "2026-09-20 12:00:00")

  test "the date index exists":
    check newDb().getValue(sql"SELECT 1 FROM sqlite_master WHERE name = 'idx_nginwho_date'") == "1"
    check not newDb().hasOldSchema()

  test "an old database with a dates table is upgraded without losing logs":
    let db = newDb()
    check insertLogs(db, @[log(uri = "/old", date = "2026-09-13 10:00:05")])

    # turn it back into the old layout, where nginwho points to a row in the dates table
    db.exec(sql"CREATE TABLE dates (id INTEGER PRIMARY KEY, date TEXT UNIQUE NOT NULL, count INTEGER NOT NULL DEFAULT 1)")
    db.exec(sql"INSERT INTO dates (id, date) VALUES (7, '2026-09-13 10:00:05')")
    db.exec(sql"ALTER TABLE nginwho ADD COLUMN date_id INTEGER")
    db.exec(sql"UPDATE nginwho SET date_id = 7, date = 0")
    check db.hasOldSchema()

    createTables(db)
    check not db.hasOldSchema()
    check db.count("sqlite_master WHERE name = 'dates'") == 0
    check db.allLogs()[0][0 .. 3] == @["2026-09-13 10:00:05", "1.1.1.1", "GET", "/old"]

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
