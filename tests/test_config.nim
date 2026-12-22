import std/[unittest, os, options]
from std/strutils import splitLines, strip, split, contains, startsWith, allCharsInSet

from config import Args, readConfigFile
from cdn import Cdn
from trap import Tactic

let tempDir = getTempDir() / "nginwho_test_config"
removeDir(tempDir)
createDir(tempDir)


proc read(content: string): Args =
  ## Writes `content` to a config file and reads it over the defaults
  let path = tempDir / "nginwho.conf"
  writeFile(path, content)
  result = Args()
  readConfigFile(path, result)


suite "config file":
  test "every setting is read":
    let args = read("""
[database]
path = /tmp/visits.db

[logs]
process = true
path = /tmp/access.log
interval = 30
omit_referrer = example.com

[cdn]
name = fastly
show_real_ips = true
block_untrusted_cidrs = true

[server]
enabled = true
root = /srv/site
port = 8080
cert = /etc/ssl/site.pem
key = /etc/ssl/site.key

[firewall]
lockdown = true
ssh_port = 65222
web_ports = 8443 8080 8443
quic_ports = 443

[trap]
enabled = true
port = 7000
max_connections = 50
max_seconds = 60
drip_min_ms = 100
drip_max_ms = 200
bombs = false
bomb_after = 5
max_saved_hits_a_day = 0
max_bombs_a_day = 0
files = /etc/nginwho/traps
""")
    check args.dbPath == "/tmp/visits.db"
    check args.processNginxLogs
    check args.logPath == "/tmp/access.log"
    check args.interval == 30_000
    check args.omitReferrer == "example.com"
    check args.cdn == Fastly
    check args.showRealIPs
    check args.blockUntrustedCidrs
    check args.serve
    check args.root == "/srv/site"
    check args.port == 8080
    check args.cert == "/etc/ssl/site.pem"
    check args.key == "/etc/ssl/site.key"
    check args.lockdown
    check args.sshPort == 65222
    check args.webPorts == @[8080, 8443]
    check args.quicPorts == @[443]
    check args.trap.enabled
    check args.trap.port == 7000
    check args.trap.maxConnections == 50
    check args.trap.maxSeconds == 60
    check args.trap.dripMinMs == 100
    check args.trap.dripMaxMs == 200
    check not args.trap.bombs
    check args.trap.bombAfter == 5
    check args.trap.maxSavedHitsADay == 0
    check args.trap.maxBombsADay == 0
    check args.trap.files == "/etc/nginwho/traps"

  test "a missing file keeps every default":
    var args = Args()
    readConfigFile(tempDir / "missing.conf", args)
    check args == Args()

  test "agents are saved lowercase, with or without a tactic":
    let args = read("""
[trap.agents]
DeepSeek = drip
gptbot = maze
bytespider
""")
    check args.trap.agents == @[
      ("deepseek", some(Tactic.drip)),
      ("gptbot", some(Tactic.maze)),
      ("bytespider", none(Tactic)),
    ]

  test "a bad value raises, naming the key and its section":
    expect ValueError:
      discard read("[firewall]\nlockdown = ture\n")
    try:
      discard read("[cdn]\nblock_untrusted_cidrs = yse\n")
      fail()
    except ValueError as e:
      check e.msg == "Bad value 'yse' for block_untrusted_cidrs in [cdn]: cannot interpret as a bool: yse"

  test "a bad port in web_ports raises":
    expect ValueError:
      discard read("[firewall]\nweb_ports = 80 70000\n")

  test "a drip minimum above the maximum raises":
    expect ValueError:
      discard read("[trap]\ndrip_min_ms = 900\ndrip_max_ms = 100\n")

  test "a bad tactic in [trap.agents] raises":
    expect ValueError:
      discard read("[trap.agents]\ngptbot = mazee\n")

  test "an unknown key or section raises, naming both":
    for (content, message) in [
        ("[firewall]\nlockdwon = true\n", "Unknown key 'lockdwon' in [firewall]"),
        ("[firewal]\nlockdown = true\n", "Unknown key 'lockdown' in [firewal]"),
        # a known key in the wrong section
        ("[server]\nenabled = true\nlockdown = true\n", "Unknown key 'lockdown' in [server]"),
        ("lockdown = true\n[logs]\nprocess = true\n", "Unknown key 'lockdown' above the first section"),
        # upper and lower case are not the same
        ("[Firewall]\nlockdown = true\n", "Unknown key 'lockdown' in [Firewall]"),
        ("[firewall]\nLockdown = true\n", "Unknown key 'Lockdown' in [firewall]"),
        # a flag in the config file
        ("[firewall]\n--lockdown\n", "Unknown key '--lockdown' in [firewall]"),
        # no value
        ("[firewall]\nlockdwon\n", "Unknown key 'lockdwon' in [firewall]"),
        # a value is cut at a comma, the rest must not be lost
        ("[firewall]\nweb_ports = 80,443\n", "Unknown key ',443' in [firewall]")]:
      try:
        discard read(content)
        checkpoint(content)
        fail()
      except ValueError as e:
        check e.msg == message

  test "a setting without a value raises, naming the key and its section":
    for (content, message) in [
        ("[firewall]\nlockdown\n", "No value for lockdown in [firewall]"),
        ("[firewall]\nlockdown\nssh_port = 22\n", "No value for lockdown in [firewall]"),
        ("[firewall]\nlockdown = \"\"\n", "No value for lockdown in [firewall]"),
        ("[server]\ncert = \"\"\n", "No value for cert in [server]"),
        # the last one counts
        ("[firewall]\nlockdown = true\nlockdown\n", "No value for lockdown in [firewall]")]:
      try:
        discard read(content)
        checkpoint(content)
        fail()
      except ValueError as e:
        check e.msg == message

  test "a syntax error raises, naming the file and the line":
    for (content, line) in [
        # a missing bracket
        ("[firewal\nlockdown = true\n", 1),
        ("# mine\n\n[firewal\n\n# close it\nlockdown = true\n", 3),
        # a colon without quotes
        ("[logs]\nomit_referrer = https://a.com\n[firewall]\nlockdown = true\n", 2),
        # an empty value takes the next word as its value, so the error is at the = after it
        ("[server]\ncert =\nkey = /a.key\n[firewall]\nlockdown = true\n", 3),
        ("[server]\ncert =\n\n[firewall]\nlockdown = true\n", 2),
        ("[server]\ncert =\n", 2),
        # a missing quote
        ("[server]\ncert = \"/a.pem\n[firewall]\nlockdown = true\n", 2),
        # lines that end the Windows way
        ("[logs]\r\nprocess = true\r\n[firewal\r\nlockdown = true\r\n", 3)]:
      try:
        discard read(content)
        checkpoint(content)
        fail()
      except ValueError as e:
        checkpoint(content)
        check e.msg.startsWith("Syntax error on line " & $line & " of " & tempDir / "nginwho.conf")

  test "quotes, comments, colons and settings given twice are read":
    let args = read("""
; a comment
[logs]
omit_referrer = "https://a.com" # another one
[server]
root: /srv/site
key =
  /a.key
port = 8080
port = 9090
[firewall]
ssh_port = 22
[server]
enabled = true
[firewall]
lockdown = true
""")
    check args.omitReferrer == "https://a.com"
    check args.root == "/srv/site"
    check args.key == "/a.key"
    check args.port == 9090
    check args.serve
    check args.sshPort == 22
    check args.lockdown
    check read("") == Args()

  test "every key in the sample configs and the README is known":
    # the keys that are commented out count too, so their # is removed
    proc uncommented(text: string): string =
      for line in text.splitLines:
        let setting = line.strip(chars = {'#', ' '})
        let isKey = '=' in setting and setting.split('=')[0].strip.allCharsInSet({'a'..'z', '_'})
        result.add((if isKey or setting == "[trap.agents]": setting else: line) & "\n")

    var full = 0
    let project = currentSourcePath.parentDir / ".."
    var configs = @[readFile(project / "nginwho.conf"),
      readFile(project / "observability/test/nginwho.conf"),
      readFile(project / "observability/test/nginwho-serve.conf")]
    for part in readFile(project / "README.md").split("```ini\n")[1..^1]:
      configs.add(part.split("```")[0])

    for config in configs:
      let args = read(uncommented(config))
      # only the two that list every setting have this one, commented out
      if args.sshPort == 22 and args.trap.files != "":
        full += 1
        check args.omitReferrer == "example.com"
        check args.cert == "/etc/ssl/example.com.pem"
        check args.quicPorts == @[443]
    check full == 2
