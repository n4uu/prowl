# prowl

[![ci](https://github.com/n4uu/prowl/actions/workflows/ci.yml/badge.svg)](https://github.com/n4uu/prowl/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/n4uu/prowl.svg)](https://pkg.go.dev/github.com/n4uu/prowl)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Hunts Contagious Interview C2 infrastructure from public telemetry.**
prowl seeds from what ThreatFox already knows about BeaverTail,
InvisibleFerret and OtterCookie, pivots through URLhaus, certificate
transparency, DNS and ASN data, puts a probability on every indicator it
reaches with the evidence behind it, and exports MISP and STIX 2.1.

The campaign itself (ports, URL paths, families, tags, shared hosting to
stay away from, evidence weights) is a YAML profile, not code. Hunting
something else is a matter of writing another one.

## Try it without a key

`prowl demo` runs the full pipeline against a built-in synthetic dataset:
fake ThreatFox, URLhaus and crt.sh answers served from inside the process,
a fake resolver for DNS and Team Cymru. Every address is from the RFC 5737
documentation ranges and every domain ends in `.example`; none of it is
real infrastructure. It exists to show what a hunt produces and to give the
tests something to assert on.

```
$ prowl demo
profile contagious-interview, 2026-11-02 08:13 UTC
25 nodes, 23 edges; 18 indicators at likely or above, 14 at very-likely or above

p     tier            type     indicator                                      last seen  why
>.99  almost-certain  ip:port  198.51.100[.]88:1224                           2026-10-23 threatfox_family: BeaverTail botnet_cc, confidence 100
>.99  almost-certain  url      hxxp://198.51.100[.]88:1224/pdown              2026-10-03 same_host: served by 198.51.100.88:1224 (base p=0.98)
>.99  almost-certain  url      hxxp://203.0.113[.]47:1224/uploads             2026-10-24 same_host: served by 203.0.113.47:1224 (base p=0.86)
>.99  almost-certain  ip:port  203.0.113[.]47:1224                            2026-10-08 same_host: serves http://203.0.113.47:1224/uploads (base p=0.98)
>.99  almost-certain  url      hxxp://203.0.113[.]47:1418/socket.io/?EIO=4... 2026-10-28 same_host: served by 203.0.113.47:1418 (base p=0.98)
>.99  almost-certain  url      hxxp://198.51.100[.]88:1224/keys               2026-10-03 same_host: served by 198.51.100.88:1224 (base p=0.98)
0.99  almost-certain  ip       203.0.113[.]47                                            same_host: same host as 203.0.113.47:1418 (base p=0.98)
0.98  almost-certain  ip:port  203.0.113[.]47:1418                            2026-10-30 threatfox_family: OtterCookie botnet_cc, confidence 100
0.96  almost-certain  ip       198.51.100[.]88                                           same_host: same host as 198.51.100.88:1224 (base p=0.98)
0.91  very-likely     sha256   5c1f0f8f4b2f6d3a9e7c0b1a2d3e4f5061728394a5b... 2026-10-21 threatfox_family: OtterCookie payload, confidence 100
0.91  very-likely     url      hxxps://assets-loader.vercel[.]app/api/ipcheck 2026-10-21 threatfox_family: OtterCookie payload_delivery, confidence 100
0.87  very-likely     ip:port  203.0.113[.]48:1418                            2026-10-12 threatfox_family: OtterCookie botnet_cc, confidence 75
0.85  very-likely     domain   api.nodecheck-cdn[.]example                    2026-10-03 threatfox_family: OtterCookie botnet_cc, confidence 100
0.84  very-likely     ip       203.0.113[.]48                                            same_host: same host as 203.0.113.48:1418 (base p=0.87)
0.72  likely          domain   cdn.nodecheck-cdn[.]example                    2026-09-30 shares_cert: shares a certificate with api.nodecheck-cdn.example (base p=0.85), 3 names...
0.72  likely          domain   metrics.devhire-portal[.]example               2026-10-02 shares_cert: shares a certificate with api.nodecheck-cdn.example (base p=0.85), 2 names...
0.72  likely          domain   nodecheck-cdn[.]example                        2026-09-30 shares_cert: shares a certificate with api.nodecheck-cdn.example (base p=0.85), 3 names...
0.69  likely          ip       203.0.113[.]49                                            resolves_to: address of api.nodecheck-cdn.example (base p=0.85)

seen but not exported
  domain   assets-loader.vercel[.]app               shared hosting (vercel.app)
  ip       192.0.2[.]80                             CDN address (AS13335 Cloudflare)
  domain   github[.]com                             benign service

notes
  crt.sh: skipped certificate 7000003 with 61 names (shared hosting or SaaS)

wrote prowl-out/{hunt.json,indicators.csv,misp-event.json,stix-bundle.json,graph.dot}
```

A few things in there are the point of the tool rather than incidental:

- Half the list was never reported anywhere. The `/keys` URL, the bare
  addresses, the three certificate siblings and `203.0.113.49` all came
  from pivoting, and each says which neighbour vouched for it.
- `assets-loader.vercel.app` is on the "not exported" list while the URL on
  it is `very-likely`. Blocking a vercel.app subdomain is fine; pivoting
  through it (crt.sh, DNS) would pull in a slice of Vercel's customers, so
  prowl doesn't.
- `cdn.nodecheck-cdn.example` shares a certificate with the C2 domain and
  is flagged, but the address it resolves to is a Cloudflare edge and is
  neither scored nor exported. Naive "domain resolves to IP, IP is now bad"
  pivoting is how blocklists end up with CDN ranges in them.
- A 61-name certificate was skipped. One cert covering two or three names is
  one operator; one covering sixty is a hosting panel.
- `198.51.100.89:1244` isn't there: it's a confidence-50 report from 300
  days ago and has decayed to `very-unlikely`. `198.51.100.90:1244`, 500
  days old, was never seeded at all (`-since 365d`).

## Why a node got its score

```
$ prowl explain 203.0.113.49
203.0.113.49  ip
p=0.692 (likely), base p=0.020 from its own evidence
found at depth 1: DNS api.nodecheck-cdn.example
meta as_name=EXAMPLE-VPS-AS Example VPS B.V., NL  asn=64500  country=NL  prefix=203.0.113.0/24

   -3.89  prior (p=0.02)
   +4.26  resolves_to      [infrastructure] LR 70.5   address of api.nodecheck-cdn.example (base p=0.85)
                                           DNS
   +0.35  same_prefix      [infrastructure] LR 2      203.0.113.0/24 also holds [203.0.113.47 203.0.113.48]
                                           graph
   +0.10  asn_cluster      [infrastructure] LR 1.5    AS64500 hosts 2 other likely nodes in this hunt
                                           Team Cymru
  ------
   +0.81  log-odds  ->  p=0.692

neighbours
  resolves-to  api.nodecheck-cdn.example                p=0.85  (DNS)
  resolves-to  nodecheck-cdn.example                    p=0.72  (DNS)
```

Every number in a score can be traced like this, down to the ThreatFox
record id or crt.sh certificate it came from. The same top reasons go into
the MISP attribute comment, the STIX indicator description and the CSV, so
whoever receives the export can see why something is on it.

## Scoring

Each node starts from a prior (the chance that an arbitrary host prowl
pivots to belongs to the campaign, 2% by default) and each piece of evidence
adds `strength * ln(LR)` to the log-odds. The likelihood ratios live in the
profile with a comment explaining them, so they can be argued with. Three
details keep the arithmetic honest:

**Correlated evidence is damped.** Naive Bayes assumes independence, and
threat intel evidence isn't: two ThreatFox reports of one IOC usually mean
one reporter copied another, and ThreatFox and URLhaus share a community.
Every signal belongs to a group; within a group the strongest counts in
full, the second at half, the third at a quarter.

**Sightings decay.** C2 addresses churn within weeks. Dated evidence loses
half its weight every `half_life_days` (120 by default). Structural
evidence, like a port or a path, doesn't.

**Association uses base scores.** "Same host as", "resolves to", "shares a
certificate with" are computed from the neighbour's *base* probability, the
score from its own direct evidence only, and only from neighbours at 0.5 or
above. Using final scores would let two weak nodes talk each other up in a
loop. Certificate evidence is diluted past five names on the cert.

Tiers use the estimative language of ICD 203, which is also MISP's
`estimative-language` taxonomy: almost-certain (95%+), very-likely (80%+),
likely (55%+), roughly-even-chance, unlikely, very-unlikely,
almost-no-chance. By default `likely` and up are exported and `very-likely`
and up get `to_ids`.

## Pivots

| From | Through | To |
| --- | --- | --- |
| profile family / tag | ThreatFox `malwareinfo`, `taginfo` | seed IOCs with evidence |
| URL, ip:port | parsing (no lookup) | the ip:port that serves it, the address |
| address | URLhaus `host`, ThreatFox `search_ioc` | URLs on it, other ports |
| address | Team Cymru (DNS) | ASN, prefix, AS name; CDN check |
| domain | DNS | addresses |
| domain | crt.sh | names sharing a certificate |
| domain | URLhaus, ThreatFox | URLs, other reports |

Shared hosting and benign services are never pivoted through. Depth (2) and
the number of nodes pivoting may add on top of the seeds (400) are capped. ASN lookups run for every address, including
ones past the depth limit, since that's what decides whether an address is
a CDN edge.

`-active` adds one more: an Engine.IO handshake (`GET
/socket.io/?EIO=4&transport=polling`, falling back to EIO=3) against every
ip:port, which confirms a live socket.io server, the OtterCookie shell
transport. That request goes to the suspected C2 from your address, so it's
off by default; send it through infrastructure you've checked (see
[wireguardian](https://github.com/n4uu/wireguardian)). `prowl probe
ip:port` does the same for a single target.

## A real run

On 2 November 2026, `prowl hunt -no-dns` with the builtin profile and default
depth (2). With `-no-dns` the only hosts contacted are the abuse.ch APIs and
crt.sh.

- **Seeds:** 372 distinct IOCs from 15 ThreatFox queries (7 family names,
  8 tags).
- **Pivots:** 111 URLhaus and 111 ThreatFox lookups, 58 crt.sh queries.
  One crt.sh query came back 404 and was skipped. 562 nodes, 342 edges.
- **Exported:** 244 indicators at `likely` or above, 113 at `very-likely`
  or above. Six came from pivoting rather than a report: three URLs on
  `api.recapcha[.]fun` from URLhaus and three `www.` names from current
  certificates of reported domains.
- **Kept out:** 73 `vercel.app` subdomains and a handful on Railway,
  jsonkeeper, npoint, mocki and jsonsilo (the URLs on them are exported, the
  domains aren't), plus `hxxps://tronscan[.]org/`, filed on ThreatFox under
  this campaign because EtherHiding loaders read from the TRON chain.

Top of the list:

| p | Indicator | Why |
| --- | --- | --- |
| >.99 | `104.234.94[.]197:1244` and `:2225` | BeaverTail C2, seven InvisibleFerret-style paths (`/client/36/346`, `/brow/...`, `/ldb/...`) on the same port |
| >.99 | `151.80.76[.]67:1224`, `51.210.52[.]212:1224` | `/api/checkStatus` on the BeaverTail port |
| >.99 | `80.190.73[.]17:5000` | OtterCandy C2 |
| >.99 | `138.226.247[.]152:80` | OtterCookie C2, confidence 95 |
| >.99 | `hxxp://84.200.33[.]163/302/parser.js` and four siblings | ContagiousDrop payloads |
| >.99 | `166.88.134[.]75:443` | tagged ContagiousInterview, malware unknown |
| 0.98 | `cryptifyhub[.]cloud` | ContagiousDrop delivery on port 6168 |
| 0.93 | `172.86.112[.]154:8085`, `:8086`, `:8087` | OtterCookie upload and socket.io ports |

Reviewed by hand: nothing near the top is a CDN, a cloud front end or a
shared host; the top is VPS addresses with direct family reports and the
URLs on them. Without DNS there is no ASN check, so that review is the
only CDN filter in this mode. One thing worth knowing when reading the
list: a bare address with three reported ports scores higher than any
of the ports (`172.86.125[.]61` is 0.98 while each `:808x` is 0.75),
because the three `same_host` links count as corroboration even though
they usually come from one report.

The first attempt at this run found these problems, all fixed:

- Seeding alone returned more IOCs than `-max-nodes`, so the hunt stopped
  before its first pivot. The cap now counts only nodes added by pivoting.
- The profile was missing four ThreatFox family names with reports tagged
  ContagiousInterview (`win.beavertail`, `osx.beavertail`, `js.ottercandy`,
  `js.contagious_drop`) and the `contagious-interview` tag spelling, which
  ThreatFox's exact-match tag query treats as a different tag. 40 more
  distinct seeds.
- A domain reported in 2026 pulled in `jenkins.`, `gitlab.` and
  `cloudbees-cd.` hosts of what looks like an unrelated company, through a
  certificate that expired in 2022. Certificates that expired before the
  `-since` window are now ignored (189 in this run).
- The front page of a legitimate service was exportable. Railway, mocki
  and jsonsilo were missing from shared hosting.
- The STIX export emitted one malware object per profile entry instead of
  per family, with an empty Malpedia link for families that have none.

## Blockchain dead drops

Some loaders don't carry their C2 at all. They look it up on a public
chain, which makes the chain the best telemetry there is: every change the
operator makes is a dated, permanent transaction. `prowl deaddrop` reads
the ones PolinRider uses, and the Polygon contracts behind the October 2026
fake-interview RAT, and prints what they say.

```
$ prowl deaddrop -json deaddrops.json -csv c2.csv
NullReceiver 0x1eef0849eda15d87f64e51c73c8442cf3c8bcef3  (second NullReceiver wallet, ...)
  347 pointer transactions, 314 on the 1000-block schedule, padding "helloipbot!!"
  2026-09-04 05:18 .. 2026-09-12 11:21    61 txs  166.88.134[.]75
  2026-10-14 01:52 .. 2026-10-14 03:18    13 txs  103.179.143[.]219
  ...
  2026-11-12 23:44 .. 2026-11-21 14:13    63 txs  95.135.181[.]84  <- current
  2026-11-11 03:34  in  0.06 ETH  0xf97062cb1b6ffa18b88e9faea373ed288a87ecd0

TRON indexes
  TCqf6ZkaQD84vYsC2cuu1jRwB6JveTaRrF   28 pointers /  29 txs, last 2026-10-07 16:09  (2026 loaders, chain 1)
  ...

BSC index 0x596dcc9fda875309ff85eba09cf5a97d8c7691bb  (Ethereum index for BSC stages, ...)
  1289 pointer transactions, 1085 on the 256-block schedule, active true
  ...
  2026-10-22 16:01 .. 2026-11-21 15:58   841 txs  BSC block 129154877 #107  0x86fa4b3c...  nonce 338

BSC writer 0x9bc1355344b54dedf3e44296916ed15653844509: next nonce 351, 51 transactions after nonce 297 that no watched index points to (indexed from Ethereum: [325 338])
```

Six kinds of dead drop are understood:

- **NullReceiver** (Ethereum). A zero-value transaction from the operator's
  wallet to an address that isn't one: bytes 0-3 and 4-7 of the recipient
  are two IPv4 addresses, the rest is the padding `helloipbot!!`. The loader
  rounds the chain head down to a multiple of 1000 and only looks at that
  block and its neighbours, so the operator's bot republishes the current C2
  there, every 1000 blocks. prowl groups the pointers into C2 periods, counts
  how many landed on schedule, and lists the ETH that came in or went out,
  which is how the gas gets paid.
- **Ethereum index for BSC stages.** What replaced TRON on 7 October 2026.
  The index wallet sends 500 wei to an address whose bytes 0-3 are a BSC
  block number and byte 4 the position of the stage transaction in that
  block, on a 256-block schedule. prowl resolves every pointer to the BSC
  transaction and the writer nonce it carries.
- **TRON memo indexes.** A memo that hex-decodes and reverses to a BSC
  transaction hash, the scheme the 2025-2026 PolinRider loaders resolve.
- **BSC stage writer.** Only the nonce is read. Compared with the last
  nonce an index points to, it says whether stages are being published that
  no known index leads to. Stages an Ethereum index resolves to are
  subtracted.
- **Polygon resolver contracts.** A key-value store: `set(bytes32,string)`
  writes a URL under a key and emits `UrlSet(bytes32 indexed key, string
  url)`, `get(bytes32)` returns it. The loader and the RAT call `get()` with
  a 31-character hex key. prowl replays every `UrlSet` since the contract was
  created, so the output is the C2 history per key, and checks it against
  what `get()` returns now. Operator wallets are watched by nonce, the same
  way as the BSC writer: a jump means a new contract or a new funding round.
- **Polygon feeds.** A contract that announces each new value in an event
  instead of storing it under a key. The ErrTraffic ClickFix kit's panel
  contract emits `(old domain, new domain)` on every change, about every
  three days; prowl replays the events into a dated list and checks the
  last one against the contract's getter.

```
$ prowl deaddrop -config ottercandy -resolvers-csv resolvers.csv
Polygon resolver 0x1a9700e5d74f64429594df53efcb6bc8c3936cb5  (team3)
  created 2026-09-17 13:35, owner 0xe9b2bb01cbde3b8447c57ad4e81627927c16732a, 10 writes
  61d64ce104c85a222cf9006b3087965  hxxp://80.190.73[.]17:5000 since 2026-09-28 09:28, 3 changes
  team3                            hxxp://80.190.73[.]17:5000 since 2026-09-28 09:28, 3 changes
...
Polygon feed 0xb6bc9e1d0b2fb96ab7c47e04cb0be477410bc1f2  (ErrTraffic overlay panel domain, ...)
  hxxps://browser.older-codes[.]beer since 2026-12-14 06:51, 63 values
Polygon wallet 0x62306bbaac0508d3be1647adeadc74ca43cacb41: nonce 30, 0 new since 30  (paid the five team deployers ...)
```

Reading every log since a deployment takes hundreds of requests. Pass the
previous `-json` report with `-prev` and the scans start after the block it
reached, which on a six-hour schedule is a handful of requests. `-prev` also
covers Blockscout refusing requests, which it started doing behind a
Cloudflare challenge in December 2026: the NullReceiver wallets and the BSC
index are then read the way the loaders read them, from the blocks on their
1000-block and 256-block schedules, on a public Ethereum node, after the
previous report. The current C2 is never missed that way; pointers off the
schedule and new transfers are, and the report marks those wallets with
`"source": "schedule"`.

```
$ prowl deaddrop -config ottercandy -prev last.json -json now.json -feeds-csv panel.csv
```

To find contracts nobody has listed yet, `prowl topics` scans Polygon for an
event signature with no address filter: every resolver of one kit, every
panel contract of one ClickFix service. The `topic scan` workflow runs it from
a GitHub runner and keeps the output on the `scans` branch.

```
$ prowl topics -topic 0x0e540ff0... -from 80000000 -json panels.json
```

The lists live in `internal/deaddrop/builtin/` (`polinrider`, `ottercandy`);
`-config file.yaml` takes your own. Only Blockscout, TronGrid and public BSC
and Polygon nodes are contacted. Old Polygon logs need a node that keeps
them; the default is Tenderly's public gateway, `-polygon-rpc` sets another.
Reads of current state fall back to publicnode when that node is rate-limiting,
and a `Retry-After` from any API is honoured. Stages are never downloaded or decrypted and the C2 servers
are never touched, so this is safe to run from CI on a schedule.

## Reproducible hunts

Every response, HTTP and DNS alike, is cached on disk under its request
(the Auth-Key header is never part of the key or the stored record).
`-offline` runs from the cache only. Run a hunt once with network access and
the exact same graph can be rebuilt next month for a report, or with a
tweaked profile, without touching the APIs again and without the answers
having changed underneath you. `-ttl` expires entries when you do want fresh
data.

## Install & use

Prebuilt binaries for Linux, macOS and Windows (amd64 and arm64) are on the
[releases page](https://github.com/n4uu/prowl/releases/latest). They're built
by GitHub Actions from the tagged commit, never on a workstation, and every
archive carries a signed build provenance attestation:

```sh
gh attestation verify prowl_*_linux_amd64.tar.gz -R n4uu/prowl
```

To build from source instead:

```sh
git clone https://github.com/n4uu/prowl
cd prowl
make build
export ABUSECH_AUTH_KEY=...                      # free: https://auth.abuse.ch/
./bin/prowl hunt                                 # seed from the profile, depth 2
./bin/prowl hunt -no-seed -depth 3 api.c2.example 203.0.113.9:1418   # start from your own IOCs
./bin/prowl hunt -seeds iocs.txt                 # one per line, defanged is fine
./bin/prowl hunt -no-dns                         # abuse.ch and crt.sh only, see below
./bin/prowl explain 203.0.113.9
./bin/prowl export -format stix -tlp green > bundle.json
./bin/prowl profile contagious-interview > my-profile.yaml   # copy and edit
./bin/prowl hunt -profile my-profile.yaml
```

Without a key, ThreatFox and URLhaus are skipped and so is profile seeding;
crt.sh, DNS and Team Cymru still work from indicators you give it.

`-no-dns` turns off A/AAAA, PTR and Team Cymru lookups. Resolving a suspect
domain can end at a name server the operator runs, so this is the mode for
when nothing at all may reach their infrastructure. The cost is the CDN
check: without an ASN, an address is only recognised as shared if the
profile's lists catch it, so review the output with that in mind.

Output, in `-out` (default `prowl-out/`):

| File | What |
| --- | --- |
| `hunt.json` | the whole graph: nodes, edges, evidence, scores, source stats. `explain` and `export` read it |
| `indicators.csv` | one row per exported indicator with its top three reasons |
| `misp-event.json` | a MISP event for `/events/add` or the import UI. `ip-dst\|port`, `domain`, `url`, `sha256` attributes with first/last seen, `to_ids` by tier, an `estimative-language` tag each, TLP at event level. Attribute UUIDs are derived from the indicator, so importing a later hunt updates instead of duplicating |
| `stix-bundle.json` | STIX 2.1: identity, intrusion set with aliases, one malware SDO per family, and per indicator an indicator SDO (`confidence` = probability), an infrastructure SDO and the observables. SCO ids use the spec's deterministic UUIDv5 scheme, so the same address has the same id no matter who produced it |
| `graph.dot` | `dot -Tsvg graph.dot > graph.svg`, coloured by tier |

## Testing

```sh
make test               # unit tests and a full hunt against the synthetic dataset
make validate-exports   # demo hunt, then STIX/MISP checked with stix2 + pymisp
```

The source parsers are tested against `httptest` servers speaking each
API's real response shapes, including the awkward bits: ThreatFox returns
`"data": "Your search did not yield any results"` (a string where an array
should be), and crt.sh lists precertificate and leaf separately. One test greps the cache directory for the Auth-Key
to make sure it never lands on disk. The export tests check the STIX
observable ids against values produced by the OASIS `stix2` library, and CI
validates the demo's bundle and event with `stix2`, `stix2-patterns` and
`pymisp`.

## Limitations

- **Coverage is whatever the community reported.** ThreatFox and URLhaus
  are crowd-sourced; a family nobody has filed under the right name won't
  seed. The tag list in the profile catches some of that.
- **No passive DNS.** Resolutions are current, not historical. A C2 domain
  that has since moved won't pivot to where it used to live. A passive DNS
  source would slot into `hunt.resolve`; there isn't a free one worth
  depending on.
- **The weights are judgement.** They're in the profile, commented, and
  `explain` shows exactly how each one moved a score, but they aren't fitted
  to labelled data. Treat `likely` as "worth an analyst's look", not as a
  verdict.
- **Dead drops need a wallet to start from.** `deaddrop` follows addresses
  someone already found in a loader. A new wallet only shows up once a new
  sample does, and the BSC writer's nonce can say that stages exist, not
  where they are: a node gives no history by address.
- **crt.sh is slow and rate-limited.** prowl spaces requests three seconds
  apart and retries 429/5xx with backoff. A cold hunt that pivots through
  many domains takes a while; a cached one takes no time.

## References

- abuse.ch [ThreatFox API](https://threatfox.abuse.ch/api/) and [URLhaus API](https://urlhaus-api.abuse.ch/)
- [crt.sh](https://crt.sh/), [Team Cymru IP to ASN mapping](https://www.team-cymru.com/ip-asn-mapping)
- OASIS [STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html) (section 2.9 for deterministic ids), [MISP core format](https://www.misp-project.org/datamodels/), [MISP estimative-language taxonomy](https://www.misp-project.org/taxonomies.html#_estimative_language)
- Campaign facts in the profile: Cisco Talos, [BeaverTail and OtterCookie evolve](https://blog.talosintelligence.com/beavertail-and-ottercookie/); MITRE ATT&CK [S1246 BeaverTail](https://attack.mitre.org/software/S1246/); ANY.RUN, [InvisibleFerret technical analysis](https://anyrun.substack.com/p/invisibleferret-malware-technical); Elastic Security Labs, [New North Korean campaign uses fake coding interviews](https://www.elastic.co/security-labs/threat-command/contagious-interview-malware-svg-steganography)

See also [crumble](https://github.com/n4uu/crumble), which handles the
sample and network-capture side of the same campaign.

## License

MIT, see [LICENSE](LICENSE).
