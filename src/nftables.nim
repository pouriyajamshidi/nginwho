import std/json
from std/os import findExe
from std/strformat import fmt
from std/strutils import split, rsplit, parseInt, splitLines, splitWhitespace, contains, startsWith
from std/algorithm import sorted
from std/logging import info, error, warn
from std/osproc import execProcess, execCmd
from std/net import parseIpAddress, IpAddress, IpAddressFamily


type
  NftError* = object of CatchableError
    ## nftables could not be read or changed. Only the blocking stops, the rest of nginwho keeps going

  NftSet* = object
    name*: string # the CDN, its Sets are <name>_IPv4 and <name>_IPv6
    ipv4*: seq[string] # both checked with validCidrs
    ipv6*: seq[string]
    ports*: seq[int] # sorted, only the CDN can reach them over TCP and UDP

  NftAttrs* = object
    ## The parts of the ruleset nginwho still has to add
    withV4Set*: bool
    withV6Set*: bool
    withNginwhoChain*: bool
    withInputChain*: bool
    withInputPolicy*: bool


const
  getRulesetCmd = "nft -j list ruleset"
  rulesFile = "/run/nginwho.nft"
  nginwhoChain = "nginwho"
  nginwhoHook = "prerouting"
  # raw, before conntrack (-200), so a dropped packet costs no connection tracking lookup
  nginwhoPrio = -300
  inputChain = "input"
  logPrefixV4 = "NGINWHO_DROPPED_v4 "
  logPrefixV6 = "NGINWHO_DROPPED_v6 "
  lockdownChain = "nginwho_input"
  logPrefixLockdown = "NGINWHO_INPUT_DROPPED "


proc ensureNftExists*() =
  ## Raises OSError when nftables is not installed
  info("Checking existence of nftables")

  if findExe("nft") == "":
    raise newException(OSError, "nftables command not found")


proc baseChain(name, hook: string, prio: int, policy: string): JsonNode =
  ## A chain in `inet filter` that packets pass through at `hook`
  %*{"family": "inet", "table": "filter", "name": name, "type": "filter",
      "hook": hook, "prio": prio, "policy": policy}


proc replaceChain(chain: JsonNode): seq[JsonNode] =
  ## Returns the commands that make the chain from scratch. A chain's hook and priority can't
  ## be changed in place, and old rules, like the ones for another CDN, must not stay, so the
  ## old chain is deleted first. Adding a chain that exists does nothing, so this makes sure
  ## there is one to delete. nft applies the file at once, so nothing gets through in between
  info("Creating " & chain["name"].getStr() & " chain")

  let chainId = %* {"family": "inet", "table": "filter", "name": chain["name"]}

  return @[
    %*{"add": {"chain": chainId}},
    %*{"flush": {"chain": chainId}},
    %*{"delete": {"chain": chainId}},
    %*{"add": {"chain": chain}}
  ]


proc portsMatch(protocol: string, ports: seq[int]): JsonNode =
  ## Matches `ports` of `protocol`, where "th" is any protocol with ports.
  ## nft lists a set of one port back as the port alone, so one port is given as it is
  let right = if ports.len == 1: %ports[0] else: %*{"set": ports}
  %*{"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": "dport"}},
      "right": right}}


proc webTraffic(ports: seq[int]): seq[JsonNode] =
  ## Matches TCP and UDP to `ports`, so HTTP/3 can't get around the CDN either
  @[
    %*{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}},
        "right": {"set": ["tcp", "udp"]}}},
    portsMatch("th", ports)
  ]


proc fromLoopback(): JsonNode =
  ## The server talking to itself, like a health check on localhost
  %*{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "lo"}}


proc limitedLog(prefix: string): seq[JsonNode] =
  ## Logs at most 10 packets a minute, so a flood can't fill the system log.
  ## A packet over the limit does not match, so this must be its own rule and never
  ## part of a drop rule, or the packet would get through
  @[%*{"limit": {"rate": 10, "burst": 5, "per": "minute"}},
    %*{"log": {"prefix": prefix}}]


proc addRule(chain: string, expr: seq[JsonNode]): JsonNode =
  %*{"add": {"rule": {"family": "inet", "table": "filter", "chain": chain,
      "expr": expr}}}


proc withoutCounters(expr: JsonNode): JsonNode =
  ## The rule without its counters, which grow as packets pass
  result = newJArray()
  for item in expr:
    if not item.hasKey("counter"):
      result.add(item)


proc chainIsCurrent(nftOutput: JsonNode, chain: JsonNode, rules: seq[JsonNode]): bool =
  ## True when the chain is hooked as `chain` says and has only `rules`, in the same order
  let name = chain["name"].getStr()
  info(fmt"Checking nftables {name} chain")

  var hooked = false
  var current, wanted: seq[JsonNode]
  for node in nftOutput:
    if node{"chain", "name"}.getStr() == name:
      hooked = node["chain"]{"hook"} == chain["hook"] and
          node["chain"]{"prio"} == chain["prio"] and
          node["chain"]{"policy"} == chain["policy"]
    elif node{"rule", "chain"}.getStr() == name:
      current.add(withoutCounters(node["rule"]["expr"]))

  for rule in rules:
    wanted.add(withoutCounters(rule["add"]["rule"]["expr"]))

  if hooked and current == wanted:
    info(fmt"{name} chain is up to date")
    return true

  warn(fmt"{name} chain is missing or not up to date")


proc inetFilterOnly(nftOutput: JsonNode): JsonNode =
  ## The part of the ruleset in `inet filter`. A chain or Set with the same name in
  ## another table, like an `input` chain in `ip filter`, is not nginwho's
  result = newJArray()
  for node in nftOutput:
    for kind, item in node:
      let table = if kind == "table": item{"name"} else: item{"table"}
      if item{"family"}.getStr() == "inet" and table.getStr() == "filter":
        result.add(node)


proc getCurrentRules(): JsonNode =
  info(fmt"Getting current nftables rules using `{getRulesetCmd}`")

  try:
    result = parseJson(execProcess(getRulesetCmd)){"nftables"}
  except CatchableError as e:
    error(fmt"Failed parsing JSON: {e.msg}")

  # we can't decide which rules to add without the current ones
  if result.isNil:
    raise newException(NftError, "Could not get current nftables rules - Are you root?")


proc writeRules(rules: JsonNode): bool =
  info(fmt"Writing nginwho rules to {rulesFile}")

  try:
    writeFile(rulesFile, rules.pretty())
    info(fmt"Successfully wrote nginwho rules to {rulesFile}")
    return true
  except IOError as e:
    error(fmt"Failed writing nginwho rules to {rulesFile}: {e.msg}")
    return false


proc applyRules() =
  info("Applying nftables rules")

  let res = execCmd(fmt"nft -j -f {rulesFile}")
  if res != 0:
    # nft prints why just before this
    raise newException(NftError, fmt"nft could not apply the rules in {rulesFile}")
  else:
    info("Successfully applied nftables rules")


proc writeRulesAndApply(rules: JsonNode) =
  # don't apply an old or unknown rules file if writing failed
  if writeRules(rules):
    applyRules()


proc setNameV4(nftSet: NftSet): string = nftSet.name & "_IPv4"
proc setNameV6(nftSet: NftSet): string = nftSet.name & "_IPv6"


proc withMask(cidr: string): string =
  ## Returns the CIDR with a prefix length, "1.2.3.4" becomes "1.2.3.4/32".
  ## Returns "" when it is not a valid IP or prefix length
  let parts = cidr.split("/")
  if parts.len > 2:
    return ""

  var ipAddr: IpAddress
  try:
    ipAddr = parseIpAddress(parts[0])
  except ValueError:
    return ""

  let maxLen = if ipAddr.family == IpAddressFamily.IPv4: 32 else: 128
  if parts.len == 1:
    return fmt"{parts[0]}/{maxLen}"

  try:
    let prefixLen = parseInt(parts[1])
    if prefixLen < 0 or prefixLen > maxLen:
      return ""
    # not the text as sent, parseInt reads "2_4" as 24 but nginx refuses it
    return fmt"{parts[0]}/{prefixLen}"
  except ValueError:
    return ""


proc validCidrs*(cidrs: JsonNode, family: IpAddressFamily): seq[string] =
  ## Returns the CIDRs of `family` with a prefix length and skips the rest.
  ## Empty when `cidrs` is missing or not a list
  for cidr in cidrs.getElems():
    let withPrefix = withMask(cidr.getStr())
    # one IPv6 range in an IPv4 Set, or the other way round, makes nft refuse all the rules
    if withPrefix == "" or (':' in withPrefix) != (family == IpAddressFamily.IPv6):
      warn(fmt"Skipping invalid CIDR: {cidr}")
      continue
    result.add(withPrefix)


proc createSet(cidrs: seq[string], setName, setType: string): seq[JsonNode] =
  ## Returns the commands that create the Set or replace the elements of an existing one.
  ## `setType` is "ipv4_addr" or "ipv6_addr", as nft names them.
  ## Adding to an existing Set keeps its old elements, so it is flushed first
  info(fmt"Creating {setType} Set")

  let setId = %* {"family": "inet", "table": "filter", "name": setName}

  var ipSet = %*{"add": {"set": {"family": "inet", "table": "filter",
      "name": setName, "type": setType, "flags": ["interval"], "elem": []}}}

  for cidr in cidrs:
    let ipAndPrefixLen = cidr.split("/")

    ipSet["add"]["set"]["elem"].add(%*{
      "prefix": {
        "addr": ipAndPrefixLen[0],
        "len": parseInt(ipAndPrefixLen[1])
      }
    }
    )

  # adding a Set that exists does nothing, so this makes sure there is one to flush.
  # nft applies the file at once, so the Set is never empty in between
  var emptySet = ipSet.copy()
  emptySet["add"]["set"].delete("elem")

  return @[emptySet, %*{"flush": {"set": setId}}, ipSet]


proc createNginwhoIPPolicy(protocol, setName, logPrefix: string,
    ports: seq[int]): seq[JsonNode] =
  ## A rule that logs and a rule that drops web traffic from outside the Set.
  ## `protocol` is "ip" or "ip6", as nft names them.
  ## The port comes first, so traffic to other ports, like SSH, skips the Set lookup
  let notFromCdn = webTraffic(ports) & @[
    %*{"match": {"op": "!=", "left": {"payload": {"protocol": protocol, "field": "saddr"}},
        "right": fmt"@{setName}"}}
  ]

  return @[
    addRule(nginwhoChain, notFromCdn & limitedLog(logPrefix)),
    addRule(nginwhoChain, notFromCdn & @[%*{"counter": {"packets": 0, "bytes": 0}},
        %*{"drop": nil}])
  ]


proc nginwhoBaseChain(): JsonNode =
  baseChain(nginwhoChain, nginwhoHook, nginwhoPrio, "accept")


proc nginwhoRules(nftSet: NftSet): seq[JsonNode] =
  # the server's own traffic does not come through the CDN
  @[addRule(nginwhoChain, @[fromLoopback(), %*{"accept": nil}])] &
    createNginwhoIPPolicy("ip", nftSet.setNameV4, logPrefixV4, nftSet.ports) &
    createNginwhoIPPolicy("ip6", nftSet.setNameV6, logPrefixV6, nftSet.ports)


proc createInputChain(): JsonNode =
  info("Creating input chain")

  return %*{"add": {"chain": baseChain(inputChain, "input", 0, "accept")}}


proc createInputChainPolicy(ports: seq[int]): JsonNode =
  info("Creating input chain policy")

  return addRule(inputChain, webTraffic(ports) & @[%*{"counter": {"packets": 0, "bytes": 0}},
      %*{"accept": nil}])


proc createRules*(nftSet: NftSet, nftAttrs: NftAttrs): JsonNode =
  info("Creating nftables rules")

  # adding a table that exists does nothing, so this makes `inet filter` only when there is none
  var rules = %* {"nftables": [{"add": {"table": {"family": "inet", "name": "filter"}}}]}

  if nftAttrs.withV4Set:
    for command in createSet(nftSet.ipv4, nftSet.setNameV4, "ipv4_addr"):
      rules["nftables"].add(command)

  if nftAttrs.withV6Set:
    for command in createSet(nftSet.ipv6, nftSet.setNameV6, "ipv6_addr"):
      rules["nftables"].add(command)

  if nftAttrs.withNginwhoChain:
    for command in replaceChain(nginwhoBaseChain()) & nginwhoRules(nftSet):
      rules["nftables"].add(command)

  if nftAttrs.withInputChain:
    rules["nftables"].add(createInputChain())

  if nftAttrs.withInputPolicy:
    rules["nftables"].add(createInputChainPolicy(nftSet.ports))

  info("Successfully created nftables rules")

  return rules


proc setExists(nftOutput: JsonNode, setName: string): bool =
  info(fmt"Checking nftables {setName} Set existence")

  for node in nftOutput:
    if node{"set", "name"}.getStr() == setName:
      info(fmt"Found nftables {setName} Set")
      return true

  warn(fmt"Set {setName} does not exist")


proc setChanged(nftOutput: JsonNode, newCidrs: seq[string],
    setName: string): bool =
  info(fmt"Checking nftables {setName} Set for changes")

  var currentSets = newSeq[string]()

  for node in nftOutput:
    if node{"set", "name"}.getStr() == setName:
      # an empty Set has no elem at all
      for elem in node["set"]{"elem"}.getElems():
        # nft lists single addresses like 1.2.3.4/32 as a plain string
        if elem.kind == JString:
          currentSets.add(withMask(elem.getStr()))
          continue
        let address = elem["prefix"]["addr"].getStr()
        let length = elem["prefix"]["len"].getInt()
        let addressAndLen = fmt"{address}/{length}"
        currentSets.add(addressAndLen)

  if sorted(currentSets) == sorted(newCidrs):
    info(fmt"Set {setName} Set has not changed")
    return false

  info(fmt"Set {setName} Set has changed")
  return true


proc inputChainExists(nftOutput: JsonNode): bool =
  info("Checking nftables input chain existence")

  for node in nftOutput:
    if node{"chain", "name"}.getStr() == inputChain:
      info(fmt"Found nftables {inputChain} chain")
      return true

  warn(fmt"{inputChain} does not exist")


proc inputChainHasPolicy(nftOutput: JsonNode, ports: seq[int]): bool =
  ## Any rule in the input chain for `ports` counts, like `tcp dport { 80, 443 } accept`
  ## from older versions or the user's own
  info("Checking nftables input chain for existing policy")

  let wanted = portsMatch("th", ports)["match"]["right"]
  for node in nftOutput:
    if node{"rule", "chain"}.getStr() != inputChain:
      continue

    for item in node["rule"]["expr"]:
      # {} gives nil instead of raising when a rule has another shape
      if item{"match", "right"} == wanted:
        info("input chain already has the required policy")
        return true

  warn(fmt"{inputChain} chain does not have the required policy")


proc requiredChanges*(nftOutput: JsonNode, nftSet: NftSet): NftAttrs =
  ## Compares the current ruleset with what nginwho needs and returns the missing parts
  let nftOutput = inetFilterOnly(nftOutput)
  return NftAttrs(
    withV4Set: not setExists(nftOutput, nftSet.setNameV4) or
        setChanged(nftOutput, nftSet.ipv4, nftSet.setNameV4),
    withV6Set: not setExists(nftOutput, nftSet.setNameV6) or
        setChanged(nftOutput, nftSet.ipv6, nftSet.setNameV6),
    withNginwhoChain: not chainIsCurrent(nftOutput, nginwhoBaseChain(),
        nginwhoRules(nftSet)),
    withInputChain: not inputChainExists(nftOutput),
    withInputPolicy: not inputChainHasPolicy(nftOutput, nftSet.ports),
  )


proc changesRequired(nftAttrs: NftAttrs): bool =
  info("Checking if there are any nftables changes required")

  for _, value in nftAttrs.fieldPairs():
    if value:
      info("nftables requires changes")
      return true

  info("No changes to nftables are required")

  return false


proc acceptOnly*(nftSet: NftSet) =
  ## Raises NftError when the rules can't be checked or applied
  info(fmt"Using `{getRulesetCmd}` to construct nftables rules ")

  # an empty set is an error in nft
  if nftSet.ports.len == 0:
    warn("No web ports to block, web_ports and quic_ports are both empty")
    return

  let nftAttrs = requiredChanges(getCurrentRules(), nftSet)

  if changesRequired(nftAttrs):
    let rules = createRules(nftSet, nftAttrs)
    writeRulesAndApply(rules)


proc lockdownBaseChain(): JsonNode = baseChain(lockdownChain, "input", 0, "drop")


proc lockdownRules(sshPorts, webPorts, quicPorts: seq[int]): seq[JsonNode] =
  ## What a web server lets in. The rest is logged and dropped
  let accept = %*{"accept": nil}

  result = @[
    addRule(lockdownChain, @[fromLoopback(), accept]),
    # replies to connections the server made, like DNS lookups and updates
    addRule(lockdownChain, @[%*{"match": {"op": "in", "left": {"ct": {"key": "state"}},
        "right": ["established", "related"]}}, accept]),
    # IPv6 can't find the router or its neighbours without these. ICMP errors about a
    # connection are let in as related. in the order nft lists them
    addRule(lockdownChain, @[%*{"match": {"op": "==",
        "left": {"payload": {"protocol": "icmpv6", "field": "type"}},
        "right": {"set": ["nd-router-advert", "nd-neighbor-solicit",
            "nd-neighbor-advert"]}}},
        accept]),
    # DHCPv6 answers from another address than it was asked on, so it is not seen as a reply
    addRule(lockdownChain, @[
      %*{"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}},
      %*{"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}},
          "right": 546}},
      accept])
  ]

  for port in sshPorts:
    result.add(addRule(lockdownChain, @[%*{"match": {"op": "==",
        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
        "right": port}}, accept]))

  # an empty set is an error in nft
  if webPorts.len > 0:
    result.add(addRule(lockdownChain, @[portsMatch("tcp", webPorts), accept]))
  # HTTP/3 runs over UDP. only opened when asked for, as most sites don't use it
  if quicPorts.len > 0:
    result.add(addRule(lockdownChain, @[portsMatch("udp", quicPorts), accept]))
  result.add(addRule(lockdownChain, @[%*{"counter": {"packets": 0, "bytes": 0}}] &
      limitedLog(logPrefixLockdown)))


proc createLockdown*(sshPorts, webPorts, quicPorts: seq[int]): JsonNode =
  result = %* {"nftables": [{"add": {"table": {"family": "inet", "name": "filter"}}}]}
  for command in replaceChain(lockdownBaseChain()) &
      lockdownRules(sshPorts, webPorts, quicPorts):
    result["nftables"].add(command)


proc lockdownIsCurrent*(nftOutput: JsonNode, sshPorts, webPorts, quicPorts: seq[int]): bool =
  chainIsCurrent(inetFilterOnly(nftOutput), lockdownBaseChain(),
      lockdownRules(sshPorts, webPorts, quicPorts))


proc lockDown*(sshPorts, webPorts, quicPorts: seq[int]) =
  ## Drops everything coming in but SSH on `sshPorts`, TCP on `webPorts`, UDP on `quicPorts`
  ## and what a server needs.
  ## Raises NftError when the rules can't be checked or applied, or when no SSH port is given
  if sshPorts.len == 0:
    # a wrong guess would lock the user out of their own server
    raise newException(NftError, "Not locking down, the SSH port is not known. " &
        "Set ssh_port under [firewall] or --sshPort")

  if not lockdownIsCurrent(getCurrentRules(), sshPorts, webPorts, quicPorts):
    writeRulesAndApply(createLockdown(sshPorts, webPorts, quicPorts))


proc parseSshPorts*(ssOutput: string): seq[int] =
  ## The ports sshd listens on, from the output of `ss -Htlnp`.
  ## Ports only the server itself can reach are left out. Before OpenSSH 9.8, those opened
  ## for X11 and `ssh -R` show up as sshd too
  for line in ssOutput.splitLines():
    if not line.contains("((\"sshd\","):
      continue
    let fields = line.splitWhitespace()
    if fields.len < 4:
      continue
    # 0.0.0.0:22 or [::]:22
    let address = fields[3]
    if address.startsWith("127.") or address.startsWith("[::1]"):
      continue
    try:
      let port = parseInt(address.rsplit(':', 1)[^1])
      if port notin result:
        result.add(port)
    except ValueError:
      discard


proc findSshPorts*(): seq[int] =
  ## Empty when sshd is not running, not found, or started by systemd's ssh.socket
  info("Looking for the ports sshd listens on")
  parseSshPorts(execProcess("ss -Htlnp"))
