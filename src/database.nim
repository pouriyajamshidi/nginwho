from db_connector/db_sqlite import DbConn, DbError, Row, SqlPrepared, sql, open,
    close, exec, tryExec, prepare, getRow, getAllRows, getValue, dbError
from db_connector/sqlite3 import PStmt, bind_text, step, reset, finalize,
    last_insert_rowid, SQLITE_OK, SQLITE_DONE, SQLITE_TRANSIENT
from std/tables import initTable, mgetOrPut, pairs
from std/strformat import fmt
from std/os import fileExists, setFilePermissions, FilePermission, createDir, parentDir
from std/strutils import parseInt, parseBiggestInt
from std/logging import info, warn, error

from nginx import Log, LastRead


type
  TrapHit* = object
    ## A row of the trap_hits table
    date*: string
    remoteIP*: string
    httpMethod*: string
    requestURI*: string
    userAgent*: string
    trap*: string   # what they were looking for
    tactic*: string # what we did to them
    bytesSent*: int
    seconds*: int
    detail*: string # the fake secret we handed out, or the credentials they tried
    body*: string   # the start of a POST body, like a login form or the code they hoped to run


const
  # dates are saved as unix seconds, in UTC, 4 bytes instead of a 19 character string.
  # strftime instead of unixepoch because unixepoch needs SQLite 3.38
  toUnix = "CAST(strftime('%s', ?) AS INTEGER)"
  # an empty `since` means all time
  toUnixOrAll = "IFNULL(CAST(strftime('%s', ?) AS INTEGER), 0)"
  fromUnix = "datetime(n.date, 'unixepoch')"

  lookupColumns = [
    "remote_ip",
    "http_method",
    "request_uri",
    "referrer",
    "user_agent",
    "non_default",
    "remote_user"
  ]

  nginwhoTable = """
    (
      id INTEGER PRIMARY KEY,
      date INTEGER NOT NULL,
      remote_ip_id INTEGER NOT NULL,
      http_method_id INTEGER NOT NULL,
      request_uri_id INTEGER NOT NULL,
      status_code INTEGER NOT NULL,
      response_size INTEGER NOT NULL,
      referrer_id INTEGER,
      user_agent_id INTEGER NOT NULL,
      remote_user_id INTEGER,
      FOREIGN KEY (remote_ip_id) REFERENCES remote_ips(id),
      FOREIGN KEY (http_method_id) REFERENCES http_methods(id),
      FOREIGN KEY (request_uri_id) REFERENCES request_uris(id),
      FOREIGN KEY (referrer_id) REFERENCES referrers(id),
      FOREIGN KEY (user_agent_id) REFERENCES user_agents(id),
      FOREIGN KEY (remote_user_id) REFERENCES remote_users(id)
    )"""

  # trap hits are rare next to normal logs, so their values are kept as they are
  # instead of being spread over lookup tables
  trapHitsTable = """
    CREATE TABLE IF NOT EXISTS trap_hits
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
    )"""


proc getDbConnection*(dbPath: string): DbConn =
  ## Raises DbError when the database can't be opened
  info(fmt"Opening Database connection to {dbPath}")

  let isNewFile = dbPath != ":memory:" and not fileExists(dbPath)

  try:
    # SQLite creates the file but not its folder, such as /var/lib/nginwho
    if isNewFile and dbPath.parentDir != "":
      createDir(dbPath.parentDir)
    let connection = open(dbPath, "", "", "")
    # WAL lets --report read while the service writes
    connection.exec(sql"PRAGMA journal_mode = WAL")
    # safe with WAL and much faster than the default FULL
    connection.exec(sql"PRAGMA synchronous = NORMAL")
    # wait for a lock instead of failing right away
    connection.exec(sql"PRAGMA busy_timeout = 5000")
    connection.exec(sql"PRAGMA foreign_keys = ON")

    # visitor IPs and URIs are private. SQLite gives the WAL files the same permissions
    if isNewFile:
      setFilePermissions(dbPath, {fpUserRead, fpUserWrite})

    return connection
  except CatchableError as e:
    raise newException(DbError, fmt"Could not open database {dbPath}: {e.msg}")


proc closeDbConnection*(db: DbConn) =
  info("Closing Database connection")

  try:
    db.close()
  except DbError as e:
    # nothing is lost, every write was committed already
    warn(fmt"Could not close database: {e.msg}")


proc topValues(db: DbConn, column: string, num: int, since: string): seq[Row] =
  ## Returns the most seen values of a column with their count, from `since` on.
  ## An empty `since` means all time
  if since == "":
    # the count column is updated on every insert, much faster than counting the nginwho table
    return db.getAllRows(sql(fmt"""
      SELECT {column}, count
      FROM {column}s
      ORDER BY count DESC, {column}
      LIMIT ?"""), num)

  return db.getAllRows(sql(fmt"""
    SELECT t.{column}, COUNT(*) AS occurrences
    FROM nginwho n
    JOIN {column}s t ON n.{column}_id = t.id
    WHERE n.date >= {toUnix}
    GROUP BY n.{column}_id
    ORDER BY occurrences DESC, t.{column}
    LIMIT ?"""), since, num)


proc getTopIPs*(db: DbConn, num: int, since = ""): seq[Row] =
  info(fmt"Getting top {num} visitor IPs")
  return topValues(db, "remote_ip", num, since)


proc getTopURIs*(db: DbConn, num: int, since = ""): seq[Row] =
  info(fmt"Getting top {num} URIs")
  return topValues(db, "request_uri", num, since)


proc getTopReferrers*(db: DbConn, num: int, since = ""): seq[Row] =
  info(fmt"Getting top {num} referrers")
  return topValues(db, "referrer", num, since)


proc getTopUserAgents*(db: DbConn, num: int, since = ""): seq[Row] =
  info(fmt"Getting top {num} user agents")
  return topValues(db, "user_agent", num, since)


proc getTopUnsuccessfulRequests*(db: DbConn, num: int, since = ""): seq[Row] =
  info(fmt"Getting top {num} unsuccessful requests")

  let statement = sql(fmt"""
  SELECT
    n.status_code,
    ru.request_uri,
    ua.user_agent,
    COUNT(*) as occurrences
  FROM nginwho n
  JOIN request_uris ru ON n.request_uri_id = ru.id
  JOIN http_methods hm ON n.http_method_id = hm.id
  JOIN user_agents ua ON n.user_agent_id = ua.id
  WHERE
      n.date >= {toUnixOrAll}
      AND n.status_code NOT BETWEEN 200 AND 399
      AND hm.http_method = 'GET'
  GROUP BY n.status_code, ru.request_uri, ua.user_agent
  ORDER BY occurrences DESC, n.status_code, ru.request_uri, ua.user_agent
  LIMIT ?
  """)

  return db.getAllRows(statement, since, num)


proc getNonDefaults*(db: DbConn, num: int, since = ""): seq[Row] =
  ## Non-default logs have no date, so `since` is ignored
  info(fmt"Getting top {num} non-default logs")
  return topValues(db, "non_default", num, "")


proc getTotalRequests*(db: DbConn, since = ""): int =
  ## Returns how many requests are saved from `since` on. An empty `since` means all time
  if since == "":
    return parseInt(db.getValue(sql"SELECT COUNT(*) FROM nginwho"))

  return parseInt(db.getValue(sql(fmt"SELECT COUNT(*) FROM nginwho WHERE date >= {toUnix}"), since))


proc getTotalNonDefaults*(db: DbConn): int =
  return parseInt(db.getValue(sql"SELECT IFNULL(SUM(count), 0) FROM non_defaults"))


proc getSpan*(db: DbConn, table: string):
    tuple[count: int, first, last: string] =
  ## How many rows the nginwho or trap_hits table has, and the dates of the first and last one,
  ## in local time as people read them. The dates are empty when the table is
  let row = db.getRow(sql(fmt"""
    SELECT COUNT(*),
      IFNULL(datetime(MIN(date), 'unixepoch', 'localtime'), ''),
      IFNULL(datetime(MAX(date), 'unixepoch', 'localtime'), '')
    FROM {table}"""))
  return (parseInt(row[0]), row[1], row[2])


proc hasColumn(db: DbConn, column: string): bool =
  ## Whether the nginwho table has this column
  return db.getValue(sql"SELECT 1 FROM pragma_table_info('nginwho') WHERE name = ?", column) == "1"


proc hasOldSchema*(db: DbConn): bool =
  ## Databases from before 3.0.0 have other tables and dates in local time, and left user_version
  ## at 0. A new database is at 0 too, but has no tables yet, so there is nothing to upgrade
  return db.getValue(sql"PRAGMA user_version") == "0" and
      db.getValue(sql"SELECT 1 FROM sqlite_master WHERE name = 'nginwho'") == "1"


proc createTables*(db: DbConn) =
  info("Creating database tables")

  # IMMEDIATE takes the write lock before looking, so the service and --report
  # can't both upgrade the same database
  db.exec(sql"BEGIN IMMEDIATE")

  let upgrade = hasOldSchema(db)

  for column in lookupColumns:
    db.exec(sql(fmt"""CREATE TABLE IF NOT EXISTS {column}s
        (
          id INTEGER PRIMARY KEY,
          {column} TEXT UNIQUE NOT NULL,
          count INTEGER NOT NULL DEFAULT 1
        )"""
      )
    )

  db.exec(sql("CREATE TABLE IF NOT EXISTS nginwho" & nginwhoTable))

  # older versions kept status codes and response sizes in their own tables, and v2 dates too.
  # Nearly every log has its own date, so that table and its index were bigger than the
  # nginwho table itself. Those dates are in local time, 'utc' turns them into UTC with the
  # time zone of this machine
  if upgrade:
    info("Moving dates, status codes and response sizes into the nginwho table, this can take a while on big databases")
    let hasDates = db.hasColumn("date_id")
    let date = if hasDates: "d.date" else: "datetime(n.date, 'unixepoch')"
    let joinDates = if hasDates: "JOIN dates d ON n.date_id = d.id" else: ""

    db.exec(sql("CREATE TABLE nginwho_new" & nginwhoTable))
    # v2 split lines at spaces, so a URI with spaces could leave a piece of text as the
    # status or size. CAST makes that 0
    db.exec(sql(fmt"""
      INSERT INTO nginwho_new
      SELECT n.id, CAST(strftime('%s', {date}, 'utc') AS INTEGER),
             n.remote_ip_id, n.http_method_id, n.request_uri_id,
             CAST(sc.status_code AS INTEGER), CAST(rs.response_size AS INTEGER),
             n.referrer_id, n.user_agent_id, n.remote_user_id
      FROM nginwho n
      JOIN status_codes sc ON n.status_code_id = sc.id
      JOIN response_sizes rs ON n.response_size_id = rs.id
      {joinDates}"""))
    db.exec(sql"DROP TABLE nginwho")
    db.exec(sql"DROP TABLE status_codes")
    db.exec(sql"DROP TABLE response_sizes")
    db.exec(sql"DROP TABLE IF EXISTS dates")
    db.exec(sql"ALTER TABLE nginwho_new RENAME TO nginwho")

  db.exec(sql(trapHitsTable))

  if upgrade:
    db.exec(sql"""
      UPDATE trap_hits
      SET date = CAST(strftime('%s', datetime(date, 'unixepoch'), 'utc') AS INTEGER)""")
  # saved together with the upgrade, so the dates are never turned into UTC twice
  db.exec(sql"PRAGMA user_version = 1")

  # one row, how far the log was read
  db.exec(sql"CREATE TABLE IF NOT EXISTS last_read (id INTEGER PRIMARY KEY, offset INTEGER NOT NULL, line TEXT NOT NULL)")

  # time window reports look up logs by date
  db.exec(sql"CREATE INDEX IF NOT EXISTS idx_nginwho_date ON nginwho(date)")
  db.exec(sql"CREATE INDEX IF NOT EXISTS idx_trap_hits_date ON trap_hits(date)")

  db.exec(sql"COMMIT")

  if upgrade:
    # give the space of the dropped tables back to the disk
    db.exec(sql"VACUUM")
    db.exec(sql"PRAGMA wal_checkpoint(TRUNCATE)")


proc getLastRow*(db: DbConn): Log =
  info("Getting the last record from database")

  let selectStatement = sql(fmt"""
    SELECT
      {fromUnix},
      ri.remote_ip,
      hm.http_method,
      ru.request_uri
    FROM nginwho n
    JOIN remote_ips ri ON n.remote_ip_id = ri.id
    JOIN http_methods hm on n.http_method_id = hm.id
    JOIN request_uris ru ON n.request_uri_id = ru.id
    ORDER BY n.id DESC
    LIMIT 1
  """)

  let row = db.getRow(selectStatement)

  # every row has a date, so an empty one means there are no rows
  if row[0] == "":
    info("No rows in database yet")
    return

  return Log(
    date: row[0],
    remoteIP: row[1],
    httpMethod: row[2],
    requestURI: row[3],
  )


proc getLastRead*(db: DbConn): LastRead =
  ## Empty when nothing was saved yet, or only by an older version
  let row = db.getRow(sql"SELECT offset, line FROM last_read")
  if row[0] != "":
    return LastRead(offset: parseBiggestInt(row[0]), line: row[1])


proc execPrepared(db: DbConn, statement: SqlPrepared, values: varargs[string]) =
  ## Runs a statement that was prepared once, so SQLite does not parse it again for every row.
  ## The values are not part of the SQL text, so a zero byte in what a bot sent can't cut it short.
  ## db_sqlite's own exec for prepared statements finalizes them on errors, which breaks a later finalize
  let stmt = PStmt(statement)
  discard reset(stmt)
  for i, value in values:
    if bind_text(stmt, int32(i + 1), value.cstring, int32(value.len),
        SQLITE_TRANSIENT) != SQLITE_OK:
      dbError(db)
  if step(stmt) != SQLITE_DONE:
    dbError(db)


proc upsert(db: DbConn, column: string, values: seq[string]) =
  ## Adds the values to the lookup table of `column`, which has its name with an s
  let table = column & "s"
  info(fmt"Processing {table} table")

  if values.len < 1:
    info(fmt"No values to insert in {table} table")
    return

  let insertQuery = db.prepare(fmt"""
    INSERT INTO {table} ({column}, count)
    VALUES (?, ?)
    ON CONFLICT ({column})
    DO UPDATE SET
      count = count + excluded.count
  """)
  defer: discard finalize(PStmt(insertQuery))

  var valueCounts = initTable[string, int]()
  for value in values:
    valueCounts.mgetOrPut(value, 0).inc

  for value, count in valueCounts.pairs:
    execPrepared(db, insertQuery, value, $count)


proc normalizeNginwhoTable(db: DbConn, logs: seq[Log]) =
  info("Populating the nginwho table")

  let defaultQuery = db.prepare(fmt"""
    INSERT INTO nginwho (
      date,
      remote_ip_id,
      http_method_id,
      request_uri_id,
      status_code,
      response_size,
      referrer_id,
      user_agent_id,
      remote_user_id
    )
    SELECT
      {toUnix},
      (SELECT id FROM remote_ips WHERE remote_ip = ?),
      (SELECT id FROM http_methods WHERE http_method = ?),
      (SELECT id FROM request_uris WHERE request_uri = ?),
      ?,
      ?,
      (SELECT id FROM referrers WHERE referrer = ?),
      (SELECT id FROM user_agents WHERE user_agent = ?),
      (SELECT id FROM remote_users WHERE remote_user = ?)
  """)
  defer: discard finalize(PStmt(defaultQuery))

  for log in logs:
    # a non-default log is only counted in the non_defaults table
    if log.nonDefault != "":
      continue
    execPrepared(db, defaultQuery,
      log.date,
      log.remoteIP,
      log.httpMethod,
      log.requestURI,
      log.statusCode,
      log.responseSize,
      log.referrer,
      log.userAgent,
      log.remoteUser
    )


proc saveLastRead(db: DbConn, lastRead: LastRead) =
  let query = db.prepare("INSERT OR REPLACE INTO last_read (id, offset, line) VALUES (1, ?, ?)")
  defer: discard finalize(PStmt(query))
  execPrepared(db, query, $lastRead.offset, lastRead.line)


proc insertLogs*(db: DbConn, logs: seq[Log], lastRead = LastRead()): bool =
  ## Saves the logs together with how far the log file was read, so a restart does not count
  ## the same lines again. Returns false when the insert failed and nothing was saved
  info(fmt"Inserting {logs.len} logs into database")

  var
    remoteIPs: seq[string]
    httpMethods: seq[string]
    requestURIs: seq[string]
    referrers: seq[string]
    userAgents: seq[string]
    nonDefaults: seq[string]
    remoteUsers: seq[string]

  for log in logs:
    if log.remoteIP.len > 0: remoteIPs.add(log.remoteIP)
    if log.httpMethod.len > 0: httpMethods.add(log.httpMethod)
    if log.requestURI.len > 0: requestURIs.add(log.requestURI)
    if log.referrer.len > 0: referrers.add(log.referrer)
    if log.userAgent.len > 0: userAgents.add(log.userAgent)
    if log.nonDefault.len > 0: nonDefaults.add(log.nonDefault)
    if log.remoteUser.len > 0: remoteUsers.add(log.remoteUser)

  try:
    # IMMEDIATE takes the write lock up front, so busy_timeout applies to the whole insert
    db.exec(sql"BEGIN IMMEDIATE")
    upsert(db, "remote_ip", remoteIPs)
    upsert(db, "http_method", httpMethods)
    upsert(db, "request_uri", requestURIs)
    upsert(db, "referrer", referrers)
    upsert(db, "user_agent", userAgents)
    upsert(db, "non_default", nonDefaults)
    upsert(db, "remote_user", remoteUsers)

    normalizeNginwhoTable(db, logs)
    saveLastRead(db, lastRead)

    db.exec(sql"COMMIT")
    return true
  except DbError as e:
    # without a rollback the transaction stays open and every next insert fails
    # tryExec because there is no transaction to roll back when BEGIN itself failed
    discard db.tryExec(sql"ROLLBACK")
    error(fmt"Failed inserting {logs.len} logs, rolled back: {e.msg}")


proc insertTrapHit*(db: DbConn, hit: TrapHit): int64 =
  ## Saves a trapped request as soon as it starts, so we know who tried what even
  ## when the bot is still hanging on a slow drip. Returns the new row id, or -1 on
  ## failure, to update the byte count and duration once the trap ends
  try:
    let query = db.prepare(fmt"""
      INSERT INTO trap_hits
        (date, remote_ip, http_method, request_uri, user_agent, trap, tactic, bytes_sent, seconds, detail, body)
      VALUES ({toUnix}, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""")
    defer: discard finalize(PStmt(query))
    execPrepared(db, query, hit.date, hit.remoteIP, hit.httpMethod, hit.requestURI,
      hit.userAgent, hit.trap, hit.tactic, $hit.bytesSent, $hit.seconds, hit.detail, hit.body)
    return last_insert_rowid(db)
  except DbError as e:
    error(fmt"Could not save trap hit: {e.msg}")
    return -1


proc finishTrapHit*(db: DbConn, id: int64, bytesSent, seconds: int,
    detail: string) =
  ## Fills in what the trap ended up sending and how long it held the bot
  if id < 0:
    return
  try:
    let query = db.prepare("""
      UPDATE trap_hits SET bytes_sent = ?, seconds = ?, detail = ?
      WHERE id = ?""")
    defer: discard finalize(PStmt(query))
    execPrepared(db, query, $bytesSent, $seconds, detail, $id)
  except DbError as e:
    error(fmt"Could not update trap hit {id}: {e.msg}")


proc getTopTrappedIPs*(db: DbConn, num: int, since = ""): seq[Row] =
  ## The busiest bots, with how many seconds they were held and how many user agents they
  ## used. Last column is the hit count
  info(fmt"Getting top {num} trapped IPs")
  return db.getAllRows(sql(fmt"""
    SELECT remote_ip, SUM(seconds), COUNT(DISTINCT user_agent), COUNT(*) AS hits
    FROM trap_hits
    WHERE date >= {toUnixOrAll}
    GROUP BY remote_ip
    ORDER BY hits DESC, remote_ip
    LIMIT ?"""), since, num)


proc getTopTraps*(db: DbConn, num: int, since = ""): seq[Row] =
  ## What the bots were after, what we did about it and how many seconds it held them
  info(fmt"Getting top {num} traps")
  return db.getAllRows(sql(fmt"""
    SELECT trap, tactic, SUM(seconds), COUNT(*) AS hits
    FROM trap_hits
    WHERE date >= {toUnixOrAll}
    GROUP BY trap, tactic
    ORDER BY hits DESC, trap
    LIMIT ?"""), since, num)


proc getTopTrappedURIs*(db: DbConn, num: int, since = ""): seq[Row] =
  info(fmt"Getting top {num} trapped URIs")
  return db.getAllRows(sql(fmt"""
    SELECT request_uri, trap, COUNT(*) AS hits
    FROM trap_hits
    WHERE date >= {toUnixOrAll}
    GROUP BY request_uri, trap
    ORDER BY hits DESC, request_uri
    LIMIT ?"""), since, num)


proc getTrappedCredentials*(db: DbConn, num: int, since = ""): seq[Row] =
  ## Usernames and passwords bots sent to the trap, mostly to the fake login pages
  info(fmt"Getting top {num} trapped credentials")
  return db.getAllRows(sql(fmt"""
    SELECT remote_ip, detail, COUNT(*) AS hits
    FROM trap_hits
    WHERE date >= {toUnixOrAll} AND detail LIKE 'tried %'
    GROUP BY remote_ip, detail
    ORDER BY hits DESC, remote_ip
    LIMIT ?"""), since, num)


proc getTopTrappedAgents*(db: DbConn, num: int, since = ""): seq[Row] =
  ## The user agents of the bots, and how many IPs used each one
  info(fmt"Getting top {num} trapped user agents")
  return db.getAllRows(sql(fmt"""
    SELECT user_agent, COUNT(DISTINCT remote_ip), COUNT(*) AS hits
    FROM trap_hits
    WHERE date >= {toUnixOrAll}
    GROUP BY user_agent
    ORDER BY hits DESC, user_agent
    LIMIT ?"""), since, num)


proc getTopTrappedBodies*(db: DbConn, num: int, since = ""): seq[Row] =
  ## What bots sent to the trap, like the code they hoped to run. Logins are left out,
  ## they have their own report. Only the start is compared, as many end in a random part
  info(fmt"Getting top {num} trapped bodies")
  return db.getAllRows(sql(fmt"""
    SELECT substr(body, 1, 100) AS start, request_uri, COUNT(*) AS hits
    FROM trap_hits
    WHERE date >= {toUnixOrAll} AND body != '' AND IFNULL(detail, '') NOT LIKE 'tried %'
    GROUP BY start, request_uri
    ORDER BY hits DESC, start, request_uri
    LIMIT ?"""), since, num)


proc getTrapTotals*(db: DbConn, since = ""): tuple[hits, seconds, bytes: int] =
  ## Total hits, seconds wasted and bytes sent, for the report header
  let row = db.getRow(sql(fmt"""
    SELECT COUNT(*), IFNULL(SUM(seconds), 0), IFNULL(SUM(bytes_sent), 0)
    FROM trap_hits
    WHERE date >= {toUnixOrAll}"""), since)
  return (parseInt(row[0]), parseInt(row[1]), parseInt(row[2]))
