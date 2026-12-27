# Implementation items for integrating the goflowd functions into rsoftflowd

日本語: [GOFLOWD-INTEGRATION.ja.md](GOFLOWD-INTEGRATION.ja.md)

## 1. About this document

This is the overall picture of the integration of the goflowd functions into rsoftflowd, with
the present state and the remaining work of each item.

It was written on 2026-12-17 from these sources:

- rsoftflowd: `c76390c` with the patches 0021 to 0023 applied
- goflowd: `0b3b256` (<https://github.com/irino/goflowd>)
- Data model: `yang/ietf-ipfix-psamp.yang`, `yang/rsoftflowd.yang` (from `goflowd.yang`); `scripts/gen_config.sh` makes `src/config/generated.rs`
- RFC 6728 (mainly sections 3 and 4)

| State | Meaning |
|---|---|
| done | Usable from the configuration file |
| part | rsoftflowd has the function, but the configuration file is not connected to it |
| todo | To be implemented |
| out? | Left out for now and refused if configured (decided for now) |

## 2. Policy

Decided:

- The goflowd functions are added with long options, and the short options of softflowd stay
  compatible (`-c` is still the control socket).
- The priorities are a free choice of the flow keys by configuration, the N to N connection of
  ObservationPoint, SelectionProcess, Cache and ExportingProcess, and conformance to RFC 6728.
- Small diffs, one fix per patch.

Proposed (not decided):

- A setting that is not implemented is an error at startup, and is not ignored.
- Nothing changes without `--config`.
- The present path and the Cache Layout path are merged into one.  Only without `--config`, a fixed Cache like that of softflowd (the Preset) is used (decided; [design](GOFLOWD-CACHE-LAYOUT-DESIGN.en.md)).

## 3. Present state

- `--config` reads the file and checks the constraints of the YANG model.
- Only the Selection Process is used, and only one is supported.  The references from
  `observationPoint` are not looked at.
- The input, the cache and the export are set by the command line options.
- The flow key is a fixed structure (`FlowKey` in `src/flow.rs`), and the templates are fixed.
- There is one flow table and one set of destinations in the whole program.

## 4. Items

### A. Reading and checking the configuration

| ID | Item | Present state and remaining work | State |
|---|---|---|---|
| A1 | Reading JSON (RFC 7951) | `src/config` | done |
| A2 | Checking types, mandatory nodes, leafrefs and so on | `validate()` of pyang-rust | done |
| A3 | Constraints that `validate()` does not check | The `when` of `exportInterval` is checked.  `default` is A5.  Other checks come with the items that start to be used | done (partly) |
| A4 | Refusing what is not supported | A setting that cannot be done is an error (`src/config/unsupported.rs`).  A setting that an option of rsoftflowd can do is connected from step 2 (not used now) | done |
| A5 | Applying `default` | `destinationPort` 4739, `ipfixVersion` 10 and `templateRefreshTimeout` 600 are applied.  Others come with the items that start to be used | done (partly) |
| A6 | Rules for the command line and the file together | Where they overlap, warn and use the configuration file (decided).  What the file does not say follows the command line | done (partly) |

### B. Connections (N to N)

The references of RFC 6728 go this way:

```
ObservationPoint --0..*--> SelectionProcess --0..1--> Cache --0..*--> ExportingProcess
```

| ID | Item | Description | State |
|---|---|---|---|
| B1 | Building the paths from the references | One path is followed; what is not on it is not used and is warned about.  A SelectionProcess without `cache` and a Cache without `exportingProcess` (valid in RFC 6728, their output is dropped) are errors for now | done (partly) |
| B2 | Several SelectionProcesses for one observation point | They work in parallel, not in series | todo |
| B3 | One SelectionProcess for several observation points | Separate Selector states for each observation point (Selection Sequence) | todo |
| B4 | Several SelectionProcesses into one Cache | Allowed by RFC 6728 section 3.1.  The present limit of one is removed here | todo |
| B5 | Several Caches | Flow table, expiry and statistics for each Cache | todo |
| B6 | Several ExportingProcesses from one Cache | Separate destinations, template state and sequence numbers | todo |
| B7 | Separating Observation Domains | Packets of different `observationDomainId` must not be in the same flow (MUST) | todo |

### C. ObservationPoint

| ID | Setting | Present state of rsoftflowd | State |
|---|---|---|---|
| C1 | `ifName` (one) | Overrides `-i` | done |
| C2 | `ifName` (several), several observation points | One input only | todo |
| C3 | `offlineFile` (goflowd) | Overrides `-r`; wins over `ifName` | done |
| C4 | `promiscuous` (goflowd) | Overrides `-N` | done |
| C5 | `snapLength` (goflowd) | Overrides `-C` | done |
| C6 | `observationDomainId` | Goes into the v9 and IPFIX headers | done |
| C7 | `direction` | `ingress` and `egress` are warned about, and both directions are observed | todo |
| C8 | `ifIndex` | `-i idx:interface` sets the number; it does not choose an interface by it | todo |
| C9 | `maxObservingPackets` (goflowd) | Seems unused in goflowd too (no reference in `config.go`) | out? |
| C10 | `pcapgoImplementation` (goflowd) | Chooses a Go library | removed from `rsoftflowd.yang` (an error when the file is read) |
| C11 | `entPhysicalName`, `entPhysicalIndex` | Needs ENTITY-MIB | out? |

### D. SelectionProcess

| ID | Item | Present state and remaining work | State |
|---|---|---|---|
| D1 | `selectAll`, `sampCountBased`, `sampTimeBased`, `sampRandOutOfN`, `sampUniProb` | `src/selector` | done |
| D2 | `filterMatch` | Main IEs supported (aliases like DSCP, precedence, separate UDP/TCP ports, `post*`; `fragmentIdentification`; `vlanId` as outermost tag; ICMP type/code; MAC addresses with `:` or `-`). If both `ieName` and `ieId` are present, allow if they match. `protocolIdentifier` supports u8 or protocol names (`+6`), no whitespace trimming. Non-zero `ieEnterpriseNumber` not supported | done (partly) |
| D3 | `filterHash` | Uses raw 2 bytes of IPv4 flags and fragment offset (RFC 5475 IPSX bits 32-63), checks packet payload length against `ipPayloadSize`, matches regardless of VLAN presence including MPLS frames. `digestOutput` not supported (needs PSAMP Packet Reports, E1) | done (partly) |
| D4 | Selectors in series, in the order of the configuration | `SelectionProcess::select` | done |
| D5 | Selector statistics (`packetsObserved`, `packetsDropped`) | Counted, not shown | part |

### E. Cache

| ID | Item | Present state and remaining work | State |
|---|---|---|---|
| E1 | `immediateCache` | A Packet Report for each packet; `-v psamp` has a fixed format | todo |
| E2 | `timeoutCache` | TCP FIN and RST do not end a flow (`-t tcp.rst=0`, `tcp.fin=0`) | done |
| E3 | `naturalCache` | The end of a TCP connection follows `-t tcp.rst` and `tcp.fin`, with their delay | done |
| E4 | `permanentCache`, `exportInterval` | No periodic export of flows that stay.  When the cache is full, a new flow is dropped and this is logged (decided).  Not a log line per packet: one when the cache becomes full, and the number dropped in the statistics (proposed) | todo |
| E5 | `maxFlows` | Overrides `-m`.  As softflowd: when it is exceeded, flows are expired and exported to make room (decided).  With `--config` (it sets `report_lack_of_resources`, as `force_expire()` of `expire.rs` needs) their flowEndReason is 5 (lack of resources).  It differs from RFC 6728 section 4.3.2 | done |
| E6 | `activeTimeout`, `idleTimeout` (seconds, 0 is infinity) | `activeTimeout` is `maxlife`; `idleTimeout` is `tcp`, `udp`, `icmp` and `general`.  When not given, the command line or the softflowd default | done |
| E7 | State values of a Cache (`activeFlows` and so on) | Goes with the statistics of E8 | out? |
| E8 | Statistics and control socket output per Cache | One table is assumed now | todo |

### F. Cache Layout and flow key

| ID | Item | Description | State |
|---|---|---|---|
| F1 | Table of Information Elements | `src/ie` (generated from the IANA registry by `scripts/gen_ie_table.py`; the 2019-07-25 version).  To be generated again from the latest registry | done |
| F2 | Resolving `ieName` / `ieId` | `src/cache/layout/compile.rs` resolves them with the table, and refuses names and numbers that differ, elements that are not in the table, and elements that are not supported.  `--config` runs a Layout (4f); the Preset of a run without `--config` is 4g | done |
| F3 | `ieLength` | The length in the table is the default, and each field can set its own (decided). Reduced-size encoding (RFC 7011 section 6.2: integers, and float64 in 4 octets) and variable length (65535). A length that is not allowed is an error | part |
| F4 | Any flow key by `isFlowKey` | A packet without the value of a key is not measured in that Cache and is counted in the statistics (decided; `Packets not matching the cacheLayout` of the statistics) | done (`--config`) |
| F5 | Non-key fields | Counters, times, TCP flags, values of the first packet | done (`--config`) |
| F6 | Templates and Data Records made at run time | Fixed templates now; the Template of a Layout is made at start (IPFIX and NetFlow v9; v1, v5, ntopng, PSAMP and `-M` are errors) | done (`--config`) |
| F7 | Direction | The leaf `direction` of `cacheLayout` (`unidirectional` or `bidirectional`, default `bidirectional`) makes each Layout `Uni` or `Bi`.  The Preset is bidirectional as now | done (`--config`) |
| F8 | Reverse Information Elements (enterprise number 29305) | Defined by RFC 6728; `isFlowKey` is not allowed.  A Reverse IE in a unidirectional Layout is warned about (its value is 0).  The check is in `compile.rs`; the export is 4e | done (`--config`) |
| F9 | IPv4 packets in a Layout of the IPv6 address elements | The leaf `ipv4MapIPv6` (default `true`): the IPv4 packets have IPv4-mapped addresses in `sourceIPv6Address` and `destinationIPv6Address`, and the address family is a part of the key.  Not defined by the IPFIX information model.  Splitting the export by the IETF elements is `splitSharedInformationElements` | done (`--config`); the split of the export: F10 |
| F10 | Split of the export | The leaf `splitSharedInformationElements` of `exportingProcess` (default `true`): what a Cache holds together (IPv4 in the IPv6 address elements, the type and the code of ICMP in `destinationTransportPort`) is exported in the four Templates of the exporter of the command line (IPv4, ICMP, IPv6, ICMPv6: IDs from 512, `TemplateIds`).  An ICMP Template has `icmpTypeCodeIPv4` (32) or `icmpTypeCodeIPv6` (139) in place of `destinationTransportPort`, and has no `sourceTransportPort` and `tcpControlBits`.  Needs `protocolIdentifier` as a key for ICMP and `ipv4MapIPv6` for the family.  NetFlow v9 allows 139 above 127 | done (`--config`) |
| F10 | ICMP type and code as `destinationTransportPort` | The leaf `icmpTypeCodeAsDestinationTransportPort` (default `true`): ICMP and ICMPv6 packets have `destinationTransportPort` (11) as `type * 256 + code` and `sourceTransportPort` (7) as 0 (as softflowd's `packet.c`).  Not defined by the IPFIX information model.  Splitting the export by the IETF elements is `splitSharedInformationElements` | done (`--config`); the split is todo |
| F11 | Enterprise-specific IEs | Needs a way to define them | out? |

The IE list in the README of goflowd is proposed as the first goal of F: keys 4, 5, 7, 8, 11,
12, 27, 28, 31, 32, 54, 56, 57, 58, 60, 139, 176 to 183, 193, 195, 196; non-keys 1, 2, 6, 21,
22, 150 to 153.

### G. ExportingProcess

| ID | Setting | Present state of rsoftflowd | State |
|---|---|---|---|
| G1 | Destination and port of `udpExporter` / `tcpExporter` | Override `-n` and `-P`; all destinations have to use one protocol | done |
| G2 | `sctpExporter` | Connected to `-P sctp`; no PR-SCTP and no multihoming | done (partly) |
| G3 | `ipfixVersion` | Overrides `-v`; 10 when neither says it; one value for all destinations | done |
| G4 | `exportMode`: `parallel`, `loadBalancing` | Overrides `-l` | done |
| G5 | `exportMode`: `fallback` | None | todo |
| G6 | `sourceIPAddress` | Overrides `-e`; one value for all destinations | done |
| G7 | `ifName` / `ifIndex` (sending) | `-S` (UDP only) | part (partly) |
| G8 | `templateRefreshPacket`, `templateRefreshTimeout` | Used with UDP; 16 packets and 600 seconds when not given.  The templates go with flow records only, so they are not sent again while there is none | done (partly) |
| G9 | `sendBufferSize` | None | todo |
| G10 | `maxPacketSize` | `--max-l4-payload-size` is the L4 payload, so it has to be converted | part |
| G11 | `rateLimit` | None | todo |
| G12 | `options` (statistics, Selection Sequence and so on) and `optionsTemplate*` | Only the fixed Options of softflowd | todo |
| G13 | `fileWriter` (RFC 5655) | None | out? |
| G14 | `transportLayerSecurity` | None | out? |

### H. Others

| ID | Item | Description | State |
|---|---|---|---|
| H1 | `collectingProcess` | `-R` receives PSAMP only; goflowd has none | out? |
| H2 | Publishing state data (`config false`) | Needs a management interface such as NETCONF | out? |
| H3 | Reloading on SIGHUP | Only logged now | out? |

## 5. Behavior of goflowd that is not to be ported

goflowd shows the functions; the behavior follows the RFCs.  These were found by reading the
code (it was not run).

- Only the first Selector by name of each SelectionProcess is used (`packetsource.go`,
  `config.go`).
- `promiscuous` turns the mode on whenever it is present, whatever its value (`config.go`).
- The comparison of flow keys compares `fragmentIdentification` with the flow label of the other
  key (`flowkey.go`).
- The range test of `sampTimeBased` is reversed: only a packet at exactly the start of an interval
  is selected (`selector.go`).
- The cache is indexed by the hash, and a collision ends the earlier flow (`cache.go`).
- The option for the configuration file is `-config`, not the `-c` of the README
  (`goflowd.go`).

## 6. Proposed order

| Step | Content | Items | Needs |
|---|---|---|---|
| 1 | Resolving and checking the paths; only one path is usable, others are errors | A3 to A5, B1 | |
| 2 | Connecting the settings of one path to the existing functions | A6, C1, C3 to C6, G1, G3, G4, G6, G8 | 1 |
| 3 | Parameters of `timeoutCache` and `naturalCache` | E2, E3, E5, E6 | 2 |
| 4 | IE table, configurable Cache Layout and flow key, bidirectional flows, merging the present path ([design](GOFLOWD-CACHE-LAYOUT-DESIGN.en.md)) | F1 to F8 | 3 |
| 5 | Several Caches and ExportingProcesses | B4 to B7, E8 | 2 |
| 6 | Several observation points | B2, B3, C2 | 5 |
| 7 | `immediateCache`, `permanentCache`, Options and the rest | E1, E4, F8, G5, G9 to G12 | 4, 5 |

Steps 4 and 5 could be done in either order; the flow key, a priority, comes first (decided).

## 7. Decided

| Item | Decision |
|---|---|
| Command line and file overlapping (A6) | Warn and use the configuration file |
| `maxFlows` (E5) | As softflowd: rather than silently missing new flows when the cache is full, export actively to make room |
| IE table (F1, F3) | Generated before the build; lengths can be changed by reduced-size encoding |
| The "out?" items | Left out for now |
| Order of steps 4 and 5 | As in section 6 |
| A full `permanentCache` | Drop the new flow and log it; the decision of E5 does not apply |
