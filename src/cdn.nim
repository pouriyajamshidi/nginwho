import std/[asyncdispatch, json]
from std/httpclient import newAsyncHttpClient, close, getContent
from std/strformat import fmt
from std/options import Option, none, some, isNone, get
from std/strutils import startsWith, split, join, toHex, capitalizeAscii, parseInt
from std/net import IpAddress, IpAddressFamily, parseIpAddress, isIpAddress
from std/algorithm import sorted
from std/hashes import hash
from std/times import getTime, format

from std/os import fileExists, moveFile, tryRemoveFile
from std/logging import info, error, warn

from nginx import reloadNginx, dateFormat
from nftables import acceptOnly, NftSet, NftError, validCidrs


type
  Cdn* = enum
    ## The CDN in front of the site. Only one at a time, nginx trusts a single real IP header
    Cloudflare = "cloudflare"
    Fastly = "fastly"

  Cidrs* = object
    cdn*: Cdn
    ipv4*: seq[string]
    ipv6*: seq[string]
    etag*: string


const
  cidrFile = "/etc/nginx/nginwho" # nginx includes this to trust the CDN's real IP header
  apiUrls: array[Cdn, string] = [
    Cloudflare: "https://api.cloudflare.com/client/v4/ips",
    Fastly: "https://api.fastly.com/public-ip-list"]
  # the header the CDN puts the visitor's IP in
  realIpHeaders*: array[Cdn, string] = [
    Cloudflare: "CF-Connecting-IP",
    Fastly: "Fastly-Client-IP"]
  timeoutMs = 10_000
  refreshMs = 6 * 60 * 60 * 1000
  retryMs = 60 * 1000

# the ranges fetched last. The firewall check keeps using them while the CDN's API is down
var lastCidrs: Option[Cidrs]

# the ranges fetched last. --serve trusts the CDN's real IP header only from these,
# and does not limit how many connections they open
var trustedRanges: seq[tuple[network: IpAddress, bits: int]]


proc name*(cdn: Cdn): string =
  ## "Cloudflare" or "Fastly", for logs and nftables Set names
  capitalizeAscii($cdn)


proc makeEtag(cdn: Cdn, ipv4, ipv6: seq[string]): string =
  ## Fastly's API has no etag, so we make one from the ranges for every CDN.
  ## The order of the ranges does not matter
  return toHex(hash($cdn & " " & sorted(ipv4 & ipv6).join(" ")))


proc parseCidrsResponse*(cdn: Cdn, jsonResponse: JsonNode): Option[Cidrs] =
  ## Only valid ranges are kept, so everything that uses them can take them as they are
  var ipv4Json, ipv6Json: JsonNode

  case cdn
  of Cloudflare:
    let apiSuccess = jsonResponse{"success"}.getBool()
    if not apiSuccess:
      warn(fmt"API `success` is not true: {apiSuccess}")
      return none(Cidrs)
    ipv4Json = jsonResponse{"result", "ipv4_cidrs"}
    ipv6Json = jsonResponse{"result", "ipv6_cidrs"}
  of Fastly:
    ipv4Json = jsonResponse{"addresses"}
    ipv6Json = jsonResponse{"ipv6_addresses"}

  let ipv4 = validCidrs(ipv4Json, IpAddressFamily.IPv4)
  let ipv6 = validCidrs(ipv6Json, IpAddressFamily.IPv6)

  # an empty list would flush its nftables Set and block all CDN traffic of that IP version
  if ipv4.len == 0 or ipv6.len == 0:
    warn("API response has no valid IPv4 or IPv6 CIDRs")
    return none(Cidrs)
  else:
    return some(Cidrs(cdn: cdn, ipv4: ipv4, ipv6: ipv6,
        etag: makeEtag(cdn, ipv4, ipv6)))


proc getCdnCIDRs(cdn: Cdn): Future[Option[Cidrs]] {.async.} =
  info(fmt"Getting {cdn.name} CIDRs")

  let apiUrl = apiUrls[cdn]
  let client = newAsyncHttpClient()
  defer: client.close()

  var jsonResponse: JsonNode

  try:
    # the whole answer is under the timeout, not only its headers. an API that stalls
    # halfway would stop the fetches and the firewall checks for good
    let request = client.getContent(apiUrl)

    if not await request.withTimeout(timeoutMs):
      error(fmt"Call to {apiUrl} timed out")
      return none(Cidrs)

    jsonResponse = parseJson(request.read())
  except CatchableError as e:
    error(fmt"Call to {apiUrl} failed: {e.msg}")
    return none(Cidrs)

  return parseCidrsResponse(cdn, jsonResponse)


proc blockOthers*(ports: seq[int]) =
  ## Lets only the CDN's ranges fetched last reach `ports`. Nothing to do before the first fetch
  if lastCidrs.isNone:
    return
  let cidrs = lastCidrs.get()
  try:
    acceptOnly(NftSet(name: cidrs.cdn.name, ipv4: cidrs.ipv4, ipv6: cidrs.ipv6, ports: ports))
  except NftError as e:
    # a firewall problem must not stop the real IPs or anything else nginwho runs
    error(e.msg)


proc trustRanges*(cidrs: Cidrs) =
  ## Replaces the ranges `visitorIP` trusts
  var ranges: seq[tuple[network: IpAddress, bits: int]]
  for cidr in cidrs.ipv4 & cidrs.ipv6:
    let parts = cidr.split('/')
    ranges.add((parseIpAddress(parts[0]), parseInt(parts[1])))
  trustedRanges = ranges


proc getCurrentEtag*(configFile: string = cidrFile): string =
  info("Getting current CIDRs ETAG")

  # normal on the first run, the file is written after this
  if not fileExists(configFile):
    info(fmt"{configFile} does not exist yet")
    return

  for line in lines(configFile):
    if line.startsWith("# Last etag:"):
      let etagLine = line.split("# Last etag: ")
      if etagLine.len > 1:
        return etagLine[1]


proc populateReverseProxyFile*(filePath: string, cidrs: Cidrs): bool =
  info(fmt"Populating CIDRs file in {filePath}")

  let now = getTime().format(dateFormat)
  # renamed over the real file at the end, so a crash halfway can't leave a broken config.
  # the name must not end in .conf, as nginx configs often include all of those
  let tempFile = filePath & ".tmp"

  try:
    # no buffer, as an error while writing it out on close, like a full disk, goes unnoticed
    let file = open(tempFile, fmWrite, bufSize = 0)
    defer: file.close()

    file.write("# ", cidrs.cdn.name, " ranges\n")
    file.write("# Last update: ", now, "\n")
    file.write("# Last etag: ", cidrs.etag, "\n\n")
    file.write("# IPv4 CIDRs\n")

    for cidr in cidrs.ipv4:
      file.write("set_real_ip_from ", cidr, ";\n")

    file.write("\n# IPv6 CIDRs\n")

    for cidr in cidrs.ipv6:
      file.write("set_real_ip_from ", cidr, ";\n")

    file.write("\n\nreal_ip_header ", realIpHeaders[cidrs.cdn], ";\n")
    moveFile(tempFile, filePath)
    return true
  except CatchableError as e:
    error(fmt"Could not write {filePath}: {e.msg}")
    discard tryRemoveFile(tempFile)
    return false


proc updateNginx*(configFile: string, cidrs: Cidrs): bool =
  ## Writes the ranges for nginx and reloads it. Returns whether nginx took them
  # nginx tests this very file, so it is written before the reload. The etag is left out
  # until the reload worked, or a failed one would look done, even after a restart
  var notLoaded = cidrs
  notLoaded.etag = ""
  if not populateReverseProxyFile(configFile, notLoaded):
    return false

  # nginx reload is graceful and does not drop open connections
  if not reloadNginx():
    return false

  return populateReverseProxyFile(configFile, cidrs)


proc fetchAndProcessIPCidrs*(cdn: Cdn, showRealIPs,
    blockUntrustedCidrs, serve: bool, webPorts: seq[int]) {.async.} =
  ## Fetches the CDN's ranges every six hours. `showRealIPs` writes them for nginx.
  ## With `serve` our own server knows the CDN by them.
  ## `blockUntrustedCidrs` lets only them reach `webPorts` through nftables.
  ## Each works without the other
  info(fmt"Fetching and processing {cdn.name} CIDRs")

  while true:
    let fetched = await getCdnCIDRs(cdn)
    if fetched.isNone:
      # try again soon, a boot without network should not leave the firewall open for six hours
      error("Failed fetching CIDRs, trying again in a minute")
      await sleepAsync(retryMs)
      continue

    let cidrs = fetched.get()
    lastCidrs = fetched

    if blockUntrustedCidrs:
      blockOthers(webPorts)

    if serve:
      trustRanges(cidrs)
    elif showRealIPs:
      let currentEtag = getCurrentEtag()
      if currentEtag != cidrs.etag:
        if not updateNginx(cidrFile, cidrs):
          error("Failed updating nginx, trying again in a minute")
          await sleepAsync(retryMs)
          continue
      else:
        info(fmt"etag has not changed {currentEtag}")

    await sleepAsync(refreshMs)


proc samePrefix(a, b: openArray[uint8], bits: int): bool =
  for i in 0 ..< bits:
    let mask = 0x80'u8 shr (i mod 8)
    if (a[i div 8] and mask) != (b[i div 8] and mask):
      return false
  return true


proc fromCdn*(ip: string): bool =
  ## Whether `ip` is in the CDN's ranges. False until the ranges are fetched
  if not isIpAddress(ip):
    return false
  let address = parseIpAddress(ip)
  for (network, bits) in trustedRanges:
    if address.family != network.family:
      continue
    if address.family == IpAddressFamily.IPv4:
      if samePrefix(address.address_v4, network.address_v4, bits): return true
    elif samePrefix(address.address_v6, network.address_v6, bits): return true


proc visitorIP*(peer, headerIP: string): string =
  ## The visitor's IP for a request from `peer` carrying `headerIP` in the CDN's real IP
  ## header. Anyone can send that header, so it only counts when the CDN sent the request
  if headerIP != "" and isIpAddress(headerIP) and fromCdn(peer):
    return headerIP
  return peer
