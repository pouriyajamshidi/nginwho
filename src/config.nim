## Reads /etc/nginwho/nginwho.conf. Command line flags win over it

from std/parsecfg import loadConfig, Config, getSectionValue, delSectionKey,
    delSection, sections, CfgParser, CfgEventKind, open, close, next, getLine
from std/streams import newStringStream
from std/strutils import parseInt, parseBool, parseEnum, toLowerAscii, split
from std/strformat import fmt
from std/os import fileExists
from std/algorithm import sorted
from std/sequtils import deduplicate
from std/tables import hasKey, `[]`, pairs, keys
from std/options import some, none
from std/logging import info

from trap import TrapConfig, Agent, Tactic
from cdn import Cdn


const
  defaultConfigFile* = "/etc/nginwho/nginwho.conf"
  defaultDbPath* = "/var/lib/nginwho/nginwho.db"
  oldDbPath* = "/var/log/nginwho.db" # where versions before 3.0.0 kept it
  nginxLogPath* = "/var/log/nginx/access.log"
  serveLogPath* = "/var/log/nginwho/access.log"


type
  Args* = object
    ## Settings from the config file and the command line. The values here are the defaults
    logPath*: string                 # empty means nginxLogPath, or serveLogPath with --serve
    dbPath*: string = defaultDbPath
    interval*: int = 10_000          # milliseconds
    omitReferrer*: string
    cdn*: Cdn = Cloudflare
    showRealIPs*: bool
    blockUntrustedCidrs*: bool
    processNginxLogs*: bool
    serve*: bool
    root*: string = "/var/www/html"
    port*: int = 80
    cert*: string                    # both empty means plain HTTP
    key*: string
    report*: bool
    lockdown*: bool
    sshPort*: int                    # 0 means the port sshd listens on
    webPorts*: seq[int] = @[80, 443] # TCP
    quicPorts*: seq[int]             # UDP, for HTTP/3
    trap*: TrapConfig



proc parsePort*(value: string): int =
  result = parseInt(value)
  if result < 1 or result > 65535:
    raise newException(ValueError, "must be between 1 and 65535")


proc parsePorts*(value: string): seq[int] =
  ## A list like "80 443" or "80,443". The config file cuts a value at a comma, so it
  ## takes spaces. Sorted, as nft lists them back
  for port in value.split({',', ' '}):
    if port != "":
      result.add(parsePort(port))
  result = sorted(deduplicate(result))


proc parseInterval*(value: string): int =
  ## Seconds in, milliseconds out
  let seconds = parseInt(value)
  if seconds < 1:
    raise newException(ValueError, "must be at least 1")
  return seconds * 1000


proc parseCdn*(value: string): Cdn =
  try:
    return parseEnum[Cdn](value.toLowerAscii())
  except ValueError:
    raise newException(ValueError, "must be cloudflare or fastly")


proc parseTactic(value: string): Tactic =
  try:
    return parseEnum[Tactic](value.toLowerAscii())
  except ValueError:
    raise newException(ValueError, "must be drip, endless, maze, login or bomb")


proc atLeast(min: int): proc (value: string): int =
  ## A parser for whole numbers that can't go below `min`
  return proc (value: string): int =
    result = parseInt(value)
    if result < min:
      raise newException(ValueError, fmt"must be at least {min}")


proc getString(config: var Config, section, key: string, fallback: string): string =
  ## A missing key keeps `fallback`, one without a value raises ValueError.
  ## Takes the key out of `config`, so the keys left at the end are the unknown ones
  if not (config.hasKey(section) and config[section].hasKey(key)):
    return fallback
  result = config.getSectionValue(section, key)
  config.delSectionKey(section, key)
  # a bare lockdown, with no = true, must not leave the firewall open
  if result == "":
    raise newException(ValueError, fmt"No value for {key} in [{section}]")


proc get[T](config: var Config, section, key: string, fallback: T, parse: proc (
    value: string): T): T =
  ## Parses the value with `parse`. A missing key keeps `fallback`, a bad value raises ValueError
  let value = config.getString(section, key, "")
  if value == "":
    return fallback
  try:
    return parse(value)
  except ValueError as e:
    raise newException(ValueError, fmt"Bad value '{value}' for {key} in [{section}]: {e.msg}")


proc checkSyntax(text, path: string) =
  ## Raises ValueError on a syntax error. loadConfig stops reading there without a word,
  ## so a lockdown below it would be lost and the firewall left open
  var parser: CfgParser
  parser.open(newStringStream(text), path)
  defer: parser.close()

  while true:
    # taken before next, which goes on to the start of the next setting
    let line = parser.getLine
    case parser.next().kind
    of cfgEof: return
    of cfgError:
      # after an empty value, the parser takes the next word as the value and only
      # fails at the = behind it, so the cause can be in the setting above
      raise newException(ValueError, fmt"Syntax error on line {line} of {path}. Look there " &
          "and in the setting above it for a missing ], a value that needs quotes, " &
          "or nothing after the =")
    else: discard


proc readConfigFile*(path: string, args: var Args) =
  ## Fills `args` from the config file. A missing file is fine, the defaults stand.
  ## Raises IOError when the file can't be read, and ValueError on a syntax error,
  ## a bad or missing value, or an unknown key
  if not fileExists(path):
    return

  info(fmt"Reading config file {path}")

  var text: string
  try:
    text = readFile(path)
  except CatchableError as e:
    raise newException(IOError, fmt"Could not read {path}: {e.msg}")

  checkSyntax(text, path)
  var config = loadConfig(newStringStream(text), path)

  args.dbPath = config.getString("database", "path", args.dbPath)

  args.processNginxLogs = config.get("logs", "process", args.processNginxLogs, parseBool)
  args.logPath = config.getString("logs", "path", args.logPath)
  args.interval = config.get("logs", "interval", args.interval, parseInterval)
  args.omitReferrer = config.getString("logs", "omit_referrer",
      args.omitReferrer)

  args.cdn = config.get("cdn", "name", args.cdn, parseCdn)
  args.showRealIPs = config.get("cdn", "show_real_ips", args.showRealIPs, parseBool)
  args.blockUntrustedCidrs = config.get("cdn", "block_untrusted_cidrs",
      args.blockUntrustedCidrs, parseBool)

  args.serve = config.get("server", "enabled", args.serve, parseBool)
  args.root = config.getString("server", "root", args.root)
  args.port = config.get("server", "port", args.port, parsePort)
  args.cert = config.getString("server", "cert", args.cert)
  args.key = config.getString("server", "key", args.key)

  args.lockdown = config.get("firewall", "lockdown", args.lockdown, parseBool)
  args.sshPort = config.get("firewall", "ssh_port", args.sshPort, parsePort)
  args.webPorts = config.get("firewall", "web_ports", args.webPorts, parsePorts)
  args.quicPorts = config.get("firewall", "quic_ports", args.quicPorts, parsePorts)

  args.trap.enabled = config.get("trap", "enabled", args.trap.enabled, parseBool)
  args.trap.port = config.get("trap", "port", args.trap.port, parsePort)
  args.trap.maxConnections = config.get("trap", "max_connections",
      args.trap.maxConnections, atLeast(1))
  args.trap.maxSeconds = config.get("trap", "max_seconds", args.trap.maxSeconds,
      atLeast(1))
  args.trap.dripMinMs = config.get("trap", "drip_min_ms", args.trap.dripMinMs,
      atLeast(0))
  args.trap.dripMaxMs = config.get("trap", "drip_max_ms", args.trap.dripMaxMs,
      atLeast(0))
  args.trap.bombs = config.get("trap", "bombs", args.trap.bombs, parseBool)
  args.trap.bombAfter = config.get("trap", "bomb_after", args.trap.bombAfter,
      atLeast(0))
  args.trap.maxSavedHitsADay = config.get("trap", "max_saved_hits_a_day",
      args.trap.maxSavedHitsADay, atLeast(0))
  args.trap.maxBombsADay = config.get("trap", "max_bombs_a_day",
      args.trap.maxBombsADay, atLeast(0))
  args.trap.files = config.getString("trap", "files", args.trap.files)

  # the pause between drips is picked from min to max, which can't be an empty range
  if args.trap.dripMinMs > args.trap.dripMaxMs:
    raise newException(ValueError, fmt"drip_min_ms ({args.trap.dripMinMs}) is above " &
        fmt"drip_max_ms ({args.trap.dripMaxMs}) in [trap]")

  # user agents to always trap. a name on its own gets the default: what any bot
  # gets for that path, and a drip for a normal page
  if config.hasKey("trap.agents"):
    for name, value in config["trap.agents"].pairs:
      var agent: Agent = (name.toLowerAscii(), none(Tactic))
      if value != "":
        try:
          agent.tactic = some(parseTactic(value))
        except ValueError as e:
          raise newException(ValueError,
              fmt"Bad value '{value}' for {name} in [trap.agents]: {e.msg}")
      args.trap.agents.add(agent)
    config.delSection("trap.agents")

  # every known key is taken out by now. a typo like lockdwon must not leave the firewall open
  for section in config.sections:
    for key in config[section].keys:
      let place = if section == "": "above the first section" else: fmt"in [{section}]"
      raise newException(ValueError, fmt"Unknown key '{key}' {place}")
