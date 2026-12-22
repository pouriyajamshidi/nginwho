# Changelog

All notable changes to **nginwho** are listed here.

## [3.0.0]

### Before you upgrade

- **Upgrade on the server itself, and keep a copy of your database.** The database is upgraded once, on the first start or `--report`. It takes a few seconds, or about half a minute with millions of visits. Saved dates are converted to UTC using the time zone of the machine that does it, and older versions can't read the database after that.
- **Reading the nginx log is now off by default,** like every other feature. Add `--processNginxLogs`, or `process = true` under `[logs]` in the config file, to keep saving visits.
- **The database moved** from `/var/log/nginwho.db` to `/var/lib/nginwho/nginwho.db`. If only the old one exists, nginwho keeps using it and asks you to move it.
- **Unknown flags and values after a space now stop nginwho.** Before, both were quietly ignored, so a typo could leave the firewall open. Write `--omitReferrer=example.com`, not `--omitReferrer example.com`.
- **Still on a version 1 database?** Convert it with v2.4.1 first. The migration flags are gone.

### Added

- **The trap** (`--trap`). Bots that look for secrets get fake files sent one byte at a time, fake logins, a maze of fake folders, endless answers or a gzip bomb instead of a 404. It works behind nginx or with `--serve`.
- The trap can also catch bots by their user agent, listed under `[trap.agents]`, and send your own fake files with `files` under `[trap]`.
- The trap has daily limits on the bombs it sends and the hits it saves, so a flood can't run up your bandwidth or fill your disk.
- Every trapped request is saved in a new `trap_hits` table: who it was, what they wanted, how long we held them, the credentials they tried and the first 1 KB of what they sent.
- **A built-in web server** (`--serve`) for static sites, so you don't need nginx. It can serve HTTPS with `--cert` and `--key`, and picks up a renewed certificate without a restart. Behind a CDN, `--showRealIps` makes it log your visitors' IPs.
- **Lockdown** (`--lockdown`). Closes the server to everything but SSH, your web ports, and what the server needs to work. Set the ports with `--sshPort`, `--webPorts` and `--quicPorts`.
- **Fastly support** (`--cdn:fastly`), next to Cloudflare. See the README to stop visitors from faking their IP.
- **A config file** at `/etc/nginwho/nginwho.conf`. Flags win over it, and a mistake in it stops nginwho with an error that says where it is.
- **Grafana.** The `observability` folder has a dashboard, a Grafana Alloy config and alert ideas. You can try it all on your machine with Docker.
- Report mode has six trap reports, a top user agents report, and database totals under `t`.

### Changed

#### Firewall

- `--blockUntrustedCidrs` works without `--showRealIps`. It gets the CDN's ranges itself, and tries again after a minute when that fails.
- It checks its rules every five minutes and puts back what is missing. Before, a firewall reload could leave the server open for up to six hours.
- It blocks UDP to the web ports too, so HTTP/3 can't be used to get around the CDN.
- It drops packets before connection tracking, which costs less, and logs at most 10 drops a minute for IPv4 and for IPv6.
- It creates the `inet filter` table when there is none, and no longer creates an `input` chain.
- The `nginwho` chain is nginwho's alone. Any other rule in it is removed.
- An nftables error is logged and no longer stops nginwho.

#### Logs and database

- The database is much smaller. A real one went from 90.7 MB to 54.9 MB. Saving logs is about 35% faster.
- Dates are saved in UTC, so the hour when the clock changes is no longer missing or there twice. Reports still show local time.
- `--omitReferrer` only drops referrers from that domain and its subdomains. Before, it also dropped a search like `google.com/search?q=example.com`.
- Fonts, scripts and styles are only skipped when they were served. A 404 on `/config.js` or a request for `/.env?x=.js` is now saved.

#### Service and build

- `nginwho.service` gives nginwho fewer rights on the system. `systemd-analyze security nginwho` goes from 8.8 to 4.0.
- `nginwho.service` lets the `adm` group read the log of `--serve`, and lets other users see how big the database is but not read it. Grafana Alloy needs both.
- nginx is reloaded once after upgrading, as the `etag` in `/etc/nginx/nginwho` is now made from the ranges.
- Building nginwho needs Nim 2.4.0 or newer. With it, nginwho checks that the HTTPS certificate of the CDN's API is for the right host.

### Removed

- V1 to V2 database migration (`--migrateV1ToV2Db`, `--v1DbPath` and `--v2DbPath`).

### Fixed

#### Firewall and CDN

- `--blockUntrustedCidrs` could block nothing when another table, like `ip filter`, had a chain or Set with the same name.
- `--blockUntrustedCidrs` could leave the CDN blocked when your own `input` chain had a rule that drops the web ports.
- `--blockUntrustedCidrs` dropped the server's own traffic to ports 80 and 443, so a `curl` on localhost hung.
- An empty CDN Set in nftables, or a range or comment added to one by hand, crashed nginwho.
- The CDN's ranges stopped updating when its API went quiet halfway through an answer.
- One bad range from the CDN's API could break the nginx config. Ranges are checked first now, and the file is replaced in one go.
- A failed nginx reload was not tried again until the CDN's ranges changed.
- `nimble install nginwho` built nginwho without SSL, so it could not get the CDN's ranges.

#### Logs and reports

- One odd log line, like `GET //` or a request with no method, stopped every line read with it from being saved.
- When the nginx log was rotated, the last lines of the old one were not saved.
- Log lines that can't be read were counted again on every restart, and a database or read error could make nginwho count the whole log again.
- A log line with a date that can't be read still counted in the top IP addresses.
- A space in the request or the referrer put parts of the log line in the wrong fields.
- The user from the `Authorization` header was never saved.
- Reports printed some control characters as they were, which a terminal can take as commands. They are shown as `\xNN` now.
- `--report=false` still started report mode.

#### Service

- `nginwho.service` did not start on a server without nginx.

## [2.4.1]

### Fixed

- In report mode, the number you type no longer shows up at the start of the prompt, like `1Select an option:`.

## [2.4.0]

### Changed

- Report mode uses colors: yellow menus, cyan prompts, red warnings, a green report title and green bars.
- CI runs the tests once per pull request instead of twice. Pushes only run the tests on `master`.

### Fixed

- The time window menu in report mode was white while the main menu was yellow.

## [2.3.1]

### Fixed

- Much lower memory use. Log lines are read in 1 MB chunks and only as much as was added is loaded, instead of a 16 MB buffer on every read.

## [2.3.0]

### Added

- Reports can be limited to the last 24 hours, 7 days or 30 days, or cover all time. The default is the last 30 days.

### Changed

- Report mode no longer mixes log lines into the results.
- Reports are shown as aligned tables with counts, percentages and bars. Long values are cut to keep the table readable.
- Top unsuccessful requests show the status code, URI and user agent in their own columns.
- Only read new lines from the nginx log instead of reading the whole file every time. Log rotation and truncation are handled.
- Big nginx logs are read in 16 MB chunks instead of all at once. After a restart, nginwho finds where it left off without loading the whole file.
- Reload nginx right away after the Cloudflare CIDRs change, as long as `nginx -t` passes. The reload is graceful and does not drop open connections.
- Use the async http client for Cloudflare so a slow call does not block log processing.
- Write nftables rules to `/run/nginwho.nft` instead of `/tmp/nginwho.nft`.
- Reduce unnecessary logging of accepted traffic.
- The systemd service restarts nginwho after a crash and has basic sandboxing.
- V1 to V2 database migration pages with `rowid` instead of `OFFSET`, which is much faster on big databases.
- Keep `.xml` requests during migration like live log processing does.
- Inserts prepare their SQL once per batch instead of once per row, about 7 times faster.
- New database files are only readable by their owner, since they hold visitor IPs and URIs.
- The database uses WAL mode, `synchronous = NORMAL`, a 5 second busy timeout and enforces foreign keys.

### Fixed

- `--migrateV1ToV2Db` flag was not recognized and depended on flag order.
- The leading `/` was removed from URIs ending with `/` (for example `/blog/` was stored as `blog`).
- Boolean flags passed without a value (for example `--showRealIps`) crashed.
- Bad flag values (for example `--interval:abc`) crashed with a stack trace instead of showing the usage.
- Empty log lines made log processing sleep.
- Logs with the same date, IP, method and URI could be inserted twice.
- Cloudflare CIDR updates stopped forever after the first change.
- Failed Cloudflare API calls crashed nginwho. The http client is now closed and has a timeout.
- Failed log inserts left the database transaction open.
- Logs from a failed insert were lost. They are now retried up to 3 times.
- Running `--report` while the service was writing could crash the service with "database is locked".
- Crashes when checking nftables rules with unexpected keys.
- Crash when the current nftables rules can't be read.
- Crash on trailing spaces or invalid CIDRs in `/etc/nginx/nginwho`.
- Crash on invalid CIDRs from the Cloudflare API.
- An empty IPv4 or IPv6 list from the Cloudflare API emptied its nftables Set and blocked all Cloudflare traffic of that IP version.
- Rules were applied even when writing the nftables rules file failed.
- The `--report` menu listed its options in a random order.
- `--report` with a wrong `--dbPath` created an empty database and crashed.
- Top unsuccessful requests showed a random user agent for each URI. Each status code, URI and user agent is now counted on its own, and the status code is shown.
- `--blockUntrustedCidrs` without `--showRealIps` slept six hours for nothing.
- Report mode crashed on Ctrl+D.
- Migration batch counting.
- `network.target` name in the systemd service.
- A request with an empty `User-Agent` made the whole batch of logs fail to save.
- CIDRs removed by Cloudflare stayed allowed in nftables, and the Sets were applied again every six hours.
- The sample `nft` commands shown when the `inet filter` table is missing failed because they never created the `input` chain.
- Crash on a single IP without a prefix length (for example `set_real_ip_from 1.2.3.4;`) in `/etc/nginx/nginwho`. Invalid prefix lengths are skipped now too.

### Removed

- Unused `insertLogV1` procedure.

## [2.2.0] - 2025-07-13

### Fixed

- `getTopUnsuccessfulRequests` reporting.
- Crashes when checking the nftables input chain for existing policy.

## [2.1.0] - 2024-11-17

### Added

- New database design that uses about 1/10th of the disk space of V1.
- V1 to V2 database migration using `--migrateV1ToV2Db`, `--v1DbPath` and `--v2DbPath`.
- Report mode using `--report` to query the database for statistics.
- Store logs that are not in the default nginx format.

### Changed

- Faster log inserts and no duplicate inserts.
- Remove trailing `/`s from URIs and referrers.

### Fixed

- Date parsing bug introduced in nginx 1.24.0.

## [2.0.0] - 2024-09-22

### Added

- IPv6 support for nftables.
- Check nginx log file existence before starting.

### Changed

- Separate database and types logic.

For older versions, see the git history.

[3.0.0]: https://github.com/pouriyajamshidi/nginwho/compare/v2.4.1...v3.0.0
[2.4.1]: https://github.com/pouriyajamshidi/nginwho/compare/v2.4.0...v2.4.1
[2.4.0]: https://github.com/pouriyajamshidi/nginwho/compare/v2.3.1...v2.4.0
[2.3.1]: https://github.com/pouriyajamshidi/nginwho/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/pouriyajamshidi/nginwho/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/pouriyajamshidi/nginwho/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/pouriyajamshidi/nginwho/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/pouriyajamshidi/nginwho/releases/tag/v2.0.0
