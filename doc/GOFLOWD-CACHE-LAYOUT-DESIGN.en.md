# Cache Layout and free choice of the flow key: design proposal (step 4)

日本語: [GOFLOWD-CACHE-LAYOUT-DESIGN.ja.md](GOFLOWD-CACHE-LAYOUT-DESIGN.ja.md)

The design of F1 to F8 (step 4) of [GOFLOWD-INTEGRATION.en.md](GOFLOWD-INTEGRATION.en.md).

"Confirmed" is a fact that was checked in the source or the RFCs, "Decided" is a decision of the
user, and "Proposal" is a suggestion.

Names in the code (decided): RFC 6728 has the Cache Layout under the Cache, so the code that
handles it is in `src/cache/layout/`, and its types, functions and variables are named with
Layout (`Layout`, `LayoutFlowTable`, `LayoutFlow`, `LayoutStats`, `LayoutEncoder`,
`LayoutClock`).  `src/cache/queue.rs` (the expiry queue) is of the Cache and stays in
`src/cache/`.  `cacheLayout` is the name of the YANG model.

## 1. Scope

Included: the table of Information Elements (F1), resolving `ieName` / `ieId` (F2), `ieLength`
(F3), `isFlowKey` (F4), non-key fields (F5), templates and Data Records made at run time (F6),
unidirectional and bidirectional flows (F7), Reverse IEs (F8), and merging the present path.

Not included: enterprise-specific IEs (F9; only the Reverse PEN is handled, in F8), several
Caches (step 5), `immediateCache` and `permanentCache` (step 7).

## 2. Decisions

| Item | Decision |
|---|---|
| Paths | The present path and the Layout path are one.  Only without `--config`, a fixed Cache like that of softflowd (the Preset) is used |
| Compatibility with goflowd | The output need not be the same; the functions have to be ported |
| A packet without the value of a key | Not measured in that Cache; counted in the statistics |
| Reduced-size encoding | Not for a field with `isFlowKey`; allowed for non-key fields |
| Non-key IEs taken from packets | Except times and counters, the value of the first packet is exported |
| Table of IEs | Generated before the build; updated by hand |
| Bidirectional flows | The Preset is bidirectional.  RFC 6728 defines a field with `ieEnterpriseNumber` 29305 as a Reverse IE, and says that the Cache MUST follow RFC 5103.  This is how bidirectional flows are expressed |
| Direction of a Biflow | In the cache the direction is decided by comparing values (one lookup).  The Initiator (the side of the first packet) is kept in the flow, and the forward direction is decided at export |
| Moving to the new path and removing the present one | Decided after the result of the equality test of 4g |

## 3. Present state (confirmed)

- The flow key is the fixed `FlowKey`; it normalizes the addresses, so both directions are one
  flow.  The forward side is not the side of the first packet but the one with the lower address
  (the lower port when equal).  The counters are kept for each direction (`src/flow.rs`).
- Without `-b`, a flow exports up to two records, one for each direction (a direction without
  packets is not exported).  With `-b`, it is one Biflow record with the Reverse (PEN 29305) IEs
  1, 2, 5 and 6.  ICMP is never a Biflow, as the type and code of a reply differ
  (`src/exporter/export_common.rs`, `export_template.rs`).
- There are four fixed templates: IPv4, ICMPv4, IPv6 and ICMPv6, chosen for each flow by `af`
  and by whether it is ICMP.  A field is a `FieldSpecEncoder { ie, length, encoder }`, and the
  `encoder` reads a `Flow`.
- `ParsedPacket` has the 5-tuple, MAC addresses, VLAN, MPLS, TCP flags, TOS, flow label,
  fragment identification, the Next Header of IPv6 and the ICMP type and code.  The main keys of
  step 4 can all be taken from it (`src/packet_parser.rs`).
- The present path has functions that a Layout does not: the levels of the key of `-T`, the
  modes of the lookup in the flow table (`flow_lookup`), the order of expiry (a `BTreeMap` of
  `ExpiryKey`), the fixed formats of NetFlow v1 and v5, ntopng, Options Templates, the MPLS label
  fields, and the form of times of `-A`.
- The only table of IEs is the 39 of `filterMatch` (`FILTER_MATCH_IES`).  `cacheLayout` is read
  and checked, and not used.
- `ipfix.xml` of goflowd is the IANA registry, dated 2019-07-25: 460 elements with a type (445
  current and 15 deprecated), numbers 1 to 491.  7 records have no type (Reserved and the ranges
  that are not assigned); they are not in the table.
- goflowd sets a key that the packet does not have to zero and makes one flow of such packets
  (`flow.go`).
- RFC 5103 names three ways to assign the direction of a Biflow (Initiator, Perimeter,
  Arbitrary), and a Directional Key Field has the reverse value in the other direction of a
  Biflow.  The table of contents and the terms were checked; the details of the text were not
  (section 6).

## 4. Design (proposal)

### 4.1 One Cache, several Layouts

A Cache holds a list of Layouts.  A packet goes to the first Layout whose keys can all be taken
from it.  A packet that fits none is not measured in that Cache and is counted in the
statistics.

- With `--config`: one Layout is made from `cacheLayout` (a Cache of RFC 6728 has one Layout).
- Without `--config` (the Preset): Layouts equal to the four present templates (ICMPv4, ICMPv6,
  IPv4, IPv6) are made from the options `-T`, `-b`, `-A` and the others.

A field of a Layout has what to do when its value is missing: "not measured" in a configured
Layout, "0" in the Preset (as now, the ports of a protocol without ports are 0).

```
cacheLayout / options --> list of Layouts
packet --extract--> values --> key --> flow table --> expiry --> Data Record
```

### 4.2 How directions are expressed

A Layout has two attributes.

| Attribute | Value | Meaning |
|---|---|---|
| Table | `Uni` | The key is as seen; one direction is one flow |
| | `Bi` | The directional keys are normalized and both directions are one flow; counters and the like are kept for each direction |
| Record | `Split` | A flow exports a record for each direction (not for a direction without packets) |
| | `Single` | One record with the forward IEs and the Reverse IEs side by side (RFC 5103) |

| Case | Table | Record | Forward |
|---|---|---|---|
| Configured Layout, `direction` unidirectional, no Reverse IE | `Uni` | `Split` (one direction, so one record) | The direction as seen |
| Configured Layout, `direction` unidirectional, with a Reverse IE | `Uni` | `Single` | The direction as seen; the Reverse values are 0, and the start of the run warns about it |
| Configured Layout, `direction` bidirectional, with a Reverse IE | `Bi` | `Single` | The side of the first packet (Initiator of RFC 5103); see 4.2.1 |
| Configured Layout, `direction` bidirectional, no Reverse IE | `Bi` | `Split` | The side of the first packet (as softflowd without `-b`, with the lower side as the Preset does) |
| Preset, without `-b` | `Bi` | `Split` | The side with the lower address (as now) |
| Preset, `-b` | `Bi` | `Single` (`Split` for ICMP) | The side with the lower address (as now) |

The forward direction of the Preset stays as it is so that the output does not change.

#### 4.2.1 Direction in the cache and the Initiator (decided)

A `Bi` flow gets its direction in the cache by comparing values.  There is no second lookup with
the reversed key.

- The directional Key Fields are compared in pairs: the pair of IP addresses, the pair of
  transport ports, then the pair of MAC addresses.  The first pair whose values differ decides.
  The side with the lower value is side 0.  When all are equal, the source of the packet is
  side 0.  This is the rule of the present `FlowKey::canonical`.
- A flow keeps the counters and the values of the first packet for side 0 and side 1 (as now),
  and also which side the first packet was on (`initiator`).
- The lookup normalizes the key of the packet and searches once.
- At export, the side of the Initiator is the forward direction.  When `initiator` is side 1,
  the pairs of the key and the forward and Reverse values are swapped when encoded.
- The Preset keeps side 0 (the lower side) as the forward direction, as now, and does not use
  `initiator`.
- A flow whose sides cannot be told apart (the same address and port at both ends) treats every
  packet as side 0.  The reverse values stay 0.

### 4.3 Reverse IEs (F8)

The YANG model of RFC 6728 says that a field with `ieEnterpriseNumber` 29305 is a Reverse IE, and
that `isFlowKey` is not available for it (confirmed).

A `cacheField` with `ieEnterpriseNumber` 29305 and the `ieId` of the forward IE (or the name of
the forward IE in `ieName`) is the IE of the reverse direction (RFC 5103).

- Only non-key IEs have a reverse: counters (1, 2), tcpControlBits (6), and the IEs that export
  the value of the first packet (5 and so on).  A time IE and flowEndReason (136) are one for the
  whole Biflow, so they have no reverse.  The IEs of the pairs of directional Key Fields (below) have none either, as they overlap the keys.
- With `isFlowKey` it is an error.
- The table is `Uni` or `Bi` by the leaf `direction` of `cacheLayout` (its default in `rsoftflowd.yang` is
  `bidirectional`), not by the Reverse IE.  A Layout with one Reverse IE or more has `Single` records.  A Reverse IE in a
  unidirectional Layout is a warning, not an error.
- The keys of `Bi` are given as pairs of directional Key Fields: (8, 12), (27, 28), (7, 11),
  (180, 181), (182, 183), (56, 57).  One side alone is an error.  A key that has the same value
  in the reverse direction (4, 58, 60) can be used as it is.  A key whose value changes in
  the reverse direction (the type and code of ICMP, ipClassOfService, flowLabelIPv6,
  fragmentIdentification and so on) is an error in a bidirectional Layout.  This list is in `src/cache/layout/compile.rs`; it has not been compared with the text of RFC 5103 yet
  (section 6).
- The template carries the Enterprise bit and 29305, as the present `-b` does (`REVERSE_PEN`).
- Later, `biflowDirection` (section 6.3 of RFC 5103) can be exported as a non-key.  It is not
  part of this work.

### 4.4 Table of IEs (F1)

- `scripts/gen_ie_table.py` (the Python standard library only) makes `src/ie/table.rs` from the
  IANA XML.  It is not run in the build: the generated file is committed.  The XML is not read
  at run time.  It is updated by hand.
- An entry has the number, name, type, semantics (deltaCounter and so on) and status (current
  or deprecated).  The top of the generated file has the `updated` date of the registry.
- The first generation uses the copy at hand, the 2019-07-25 version (`ipfix.xml` of goflowd).
  Please generate it again from the latest IANA file.
- The table of `filterMatch` (F2) moves to this table in a later patch.

### 4.5 Supported IEs

Only the IEs of the table that rsoftflowd can make a value for can be used in a Layout.  For
the others, startup fails, and the message tells "not in the table" from "in the table, not
supported".

| Class | IEs (number) |
|---|---|
| Key or non-key (values of packets) | protocolIdentifier (4), ipClassOfService (5), sourceTransportPort (7), sourceIPv4Address (8), destinationTransportPort (11), destinationIPv4Address (12), sourceIPv6Address (27), destinationIPv6Address (28), flowLabelIPv6 (31), icmpTypeCodeIPv4 (32), fragmentIdentification (54), sourceMacAddress (56), postDestinationMacAddress (57), vlanId (58), ipVersion (60), icmpTypeCodeIPv6 (139), icmpTypeIPv4 (176), icmpCodeIPv4 (177), icmpTypeIPv6 (178), icmpCodeIPv6 (179), udpSourcePort (180), udpDestinationPort (181), tcpSourcePort (182), tcpDestinationPort (183), nextHeaderIPv6 (193), ipDiffServCodePoint (195), ipPrecedence (196) |
| Non-key only (aggregates) | octetDeltaCount (1), packetDeltaCount (2), tcpControlBits (6), flowEndSysUpTime (21), flowStartSysUpTime (22), flowStartSeconds (150), flowEndSeconds (151), flowStartMilliseconds (152), flowEndMilliseconds (153), flowEndReason (136) |

All the IEs in the README of goflowd are included.

When a value is missing (`src/cache/layout/extract.rs`; a packet without the value of a key field is
not measured):

- An IPv4 address (8, 12) is of an IPv4 packet only, and an IPv6 one (27, 28, 31, 193) of an IPv6
  packet only.
- A port (7, 11) is of a packet whose TCP, UDP, DCCP or SCTP header was read; 180 and 181 are of
  UDP only, 182 and 183 of TCP only.  A fragment without the header or a cut header has none.
- The type and code of ICMP (32, 139, 176 to 179) are of a packet whose ICMP or ICMPv6 header
  was read.
- fragmentIdentification (54) is the Identification of IPv4, or that of the IPv6 Fragment
  header; 0 for IPv6 without the header (as `ParsedPacket::frag_id` says).
- The MAC addresses (56, 57) are always there, and 0 when the link layer is not Ethernet;
  `ParsedPacket` cannot tell the two cases apart.
- vlanId (58) is the VLAN id of the innermost tag, 0 for an untagged frame (as the flows of the
  options have it).
- tcpControlBits (6) is the flags of a TCP packet; the OR over a flow is made by the Cache.

The pairs of directional Key Fields (8 and 12, 27 and 28, 7 and 11, 180 and 181, 182 and 183,
56 and 57) are in `src/cache/layout/pairs.rs`.

### 4.6 Checking a Layout (F2, F3, F4)

- When both `ieName` and `ieId` are given, they have to be the same entry of the table; when
  neither is given, it is an error.
- `ieEnterpriseNumber` is 0 or 29305 only.  Anything else is an error (F9).
- Using the same IE twice (a Reverse IE is a different one) is an error.  When no field has
  `isFlowKey`, the whole Cache is one flow.
- Without `ieLength` the length is the standard one of the table.  Non-key unsigned and signed
  integers can be shorter than the standard (reduced-size encoding, RFC 7011 section 6.2), and
  float64 can be 4.  A field with `isFlowKey` has the standard length only.  A length other than
  the standard for any other type is an error.  Variable-length types (string, octetArray) are
  not supported.
- With NetFlow v9 (`-v 9`) an IE with a number over 127 is an error.  `-v 5` and `-v 1` cannot be
  used with a configured Layout.
- `-T` and `-b` are ignored, with a warning, when there is a configured Layout (A6).

### 4.7 Flow table and aggregation (F4, F5)

- The key is the bytes of the values of the key fields, in the order of the Layout.  In `Bi`
  it is the key normalized by the comparison of 4.2.1.
- A flow holds the counters, the first and last times, the OR of the TCP flags, and the values
  of the first packet.  In `Bi` the counters and the like are kept for each direction.
- Aggregation: a deltaCounter is added; tcpControlBits is ORed (the cumulative flags); times are
  the minimum and the maximum; any other IE taken from a packet is the value of the first packet
  (of each direction in `Bi`).
- A counter of reduced size makes the flow expire before it overflows.
- Expiry follows the settings of step 3 (`activeTimeout`, `idleTimeout`, `maxFlows`,
  `timeoutCache` and `naturalCache`).  What is shared, and what a Layout changes, is in 4.7.1.
  The TCP flags are kept even when they are not a field, so FIN and RST of a `naturalCache`
  work.

### 4.7.1 What expiry shares

The present mechanism of expiry (`src/expire.rs`, `src/capture.rs`, `src/stats.rs`) was read to
see which parts depend on a type.

Confirmed:

| Part | Content | Dependence on `Flow` / `FlowKey` |
|---|---|---|
| Order | `BTreeMap<ExpiryKey, Arc<FlowKey>>`.  An `ExpiryKey` is the second of the expiry and `flow_seq`.  `expires_at` 0 is "expire at once" | The type of the key only |
| Next expiry (`next_expire`) | Rounded by `expiry_interval`, and the wait of `poll()` | None (the queue only) |
| Scan (`scan_expiries`) | Takes the expired entries from the front.  The modes (Normal, All, Forced), the current time with `-a`, resetting the boot time of `-I` | What follows depends on it: removing from `flows`, `update_statistics`, `send_flows(&[&Flow])`, `Vec<Flow>` to the thread of `-M` |
| Forcing (`force_expire`, `expire_over_limit`) | Sets `expires_at` of the first N entries to 0 and scans again; used when `maxFlows` is exceeded | Writes `expiry_key` and `expiry_reason` in the `Flow` of `flows`, and `flow_end_reason` (5) only with `report_lack_of_resources`, which `--config` sets |
| Computing the expiry (`update_flow_expiry`) | `maximum_lifetime`, `octets > 2^31`, TCP RST (either direction) and FIN (both directions), UDP, ICMP, the general timeout | `octets[2]`, `tcp_flags[2]`, `key.protocol`, times |
| Statistics (`update_statistics`) | Counts by reason of expiry, and statistics by protocol | `key.protocol`, `octets[2]`, `packets[2]` |
| Timeout settings | `tcp_timeout`, `maximum_lifetime`, `max_flows` and the like of `FlowTrackParameters` | None (numbers only) |

`tracker.expiries` is touched directly in 3 places of `capture.rs`, 1 of `stats.rs` and 1 of
`bin/rsoftflowd.rs` (`clear`).

Proposal: share the queue only.

- Shared: `ExpiryKey`, `ExpiryReason`, `ExpireMode`, the timeouts and `max_flows` of
  `FlowTrackParameters`, and the constants of flowEndReason.
- New for the Layout: an `ExpiryQueue<K>` that does not depend on a type (the order, the scan,
  forcing and the next expiry, written with the same rules as `expire.rs`), and for the flows of
  a Layout the computation of the expiry, the statistics and the export.
- The present path is not changed.  It moves to `ExpiryQueue` in 4h, or goes away in 4i.
- Reason: making the present functions generic over the type would touch the tuned path of
  `flow_cb` (for example `move_expiry` is `inline(never)`) and the behavior that 4g compares.  It
  is less risky to write a new queue with the same rules, and to show with a differential test
  (the same operations given to the present `BTreeMap` and to the new queue) that the order and
  the reasons of what is taken out are the same.

What a Layout changes from the present behavior (proposal):

1. **FIN**: `Bi` keeps both directions. For `Uni`, because IPFIX and biflow RFCs (RFC 7011, RFC 5103) do not define flow expiration rules or TCP FIN trigger behaviors, its own direction's FIN starts the wait of `tcp.fin`. RST in either direction.
2. **A counter that is too large**: Ideally, counters should accumulate up to the immediate point prior to overflow. When an addition would cause an arithmetic overflow or digit overflow, the state immediately preceding the overflow should trigger flow expiration. Since octets and similar counters have `uint64` as their maximum size, internal comparisons should utilize `uint128`, expiring the flow only when the upper limit of the Reduced Encoding Size counter is exceeded. Note that this behavior differs from `softflowd`, meaning backward compatibility is not maintained. In testing, when byte-level exact matches are required, tests should be conducted within $2^{31}$, and byte-level comparisons above that threshold should not expect an exact match.
3. **Timeouts by protocol**: `softflowd`, originally created in the NetFlow v1/v5 era, has per-protocol timeouts as an undefined proprietary implementation, which is not defined in any RFC. If `protocolIdentifier` is not a key, the protocol should not be tracked or considered; therefore, only the general Active Timeout should be used, and per-protocol timeouts should not be referenced.
4. **Statistics**: Statistics by protocol are maintained only when the Layout includes a `protocolIdentifier` field. The counts by reason and the like are the same.
5. **The thread of `-M`** takes a `Vec<Flow>`. Sending the flows of a Layout is handled in 4g; 4f makes `--config` with `-M` an error.
6. **`flow_lookup=hash`** (the C behavior in which a collision expires the earlier flow) depends on the hash of `FlowKey`. 4g checks whether the same hash can be made from the key values of the Preset. If not, only this mode is left out of 4h.

### 4.8 Export (F6)

- One Template for each Layout (Template IDs from 512: RFC 7011 keeps the IDs below 256 for the Sets, the
  Options Template starts at 256, and a Layout has up to four Templates.  Without `--config` the Preset keeps the IDs of
  softflowd: 1024 (IPv4), 1025 (ICMPv4), 2048 (IPv6), 2049 (ICMPv6) and 256 for the Options Template).  A Data Record is encoded in the order
  of the Layout.  `Split` writes a record for each direction.
- The header, the Observation Domain ID and the sending are the existing ones.  The
  resending of the Template follows `templateRefresh*` of step 2, but each Layout keeps its own
  count and time, because each has its own Template.
- The IE type decides the form of a time IE (`-A` is not used with a configured Layout).
- NetFlow v1 and v5, and ntopng, take the values of IEs from the flows of the Preset.  They do
  not need a Layout.

### 4.9 How to merge, and the risk

The main risk of merging is keeping the output of the Preset exactly as it is now, byte for
byte.  The comparison with the C version (the byte-by-byte comparison of softflowd-tools) and
the existing tests are the means to check it.

- First the path of the configured Layout is made (4a to 4f).  Meanwhile, runs without
  `--config` use the present path.
- Then the Layouts of the Preset are made, and the tests show that, with the same input, the
  output is the same as that of the present path (4g).
- When this is confirmed, runs without `--config` move to the new path (4h) and the present
  path is removed (4i).  If some behavior that only the present path has, such as the modes of
  `flow_lookup` or the order of expiry, does not match, how to handle it is decided from the
  result of 4g.

## 5. Patches (proposal)

| No. | Content | Tests |
|---|---|---|
| 4a | The generating script and `src/ie` (table and lookup) | Number of entries, round trip of name and number, the 39 IEs of `filterMatch` are in the table |
| 4b | Taking values, and the pairs of directional Key Fields | For each item, the value of a packet and the expected one |
| 4c | Checking `cacheLayout` (with the rules of Reverse IEs and `Bi`) | An error for each rule of 4.3 and 4.6 |
| 4d | Flow table and aggregation (`Uni`, `Bi`), `ExpiryQueue`, expiry | The rules of aggregation, `maxFlows`, timeouts, a differential test of `ExpiryQueue` against the present `BTreeMap` |
| 4e | Template and Data Record (`Split`, `Single`, Reverse PEN) | The bytes |
| 4f | Connecting `--config`, warnings, statistics | Read a pcap and check the output |
| 4g | The Layouts of the Preset, and the test of equality with the present path | Same output on the same pcap |
| 4h | Moving runs without `--config` to the new path | All the existing tests, the comparison with the C version |
| 4i | Removing the present path | Same |

## 6. Not checked yet

- The details of the text of RFC 5103: the assignment of directions in section 5, and which IEs
  have a Reverse in section 6.  They are compared with the lists implemented in 4c (the IEs that can have a Reverse, the keys of `Bi`), and 4.3 is corrected.
- Whether the new IANA registry has IEs whose type or name differs from the 2019 version.  The
  generating script will show it.
- The details of the rule that expires a flow before a reduced-size counter overflows (RFC 7011
  section 6.2).
- How a time IE is encoded in NetFlow v9.  The proposal is that v9 times are the relative ones,
  21 and 22, only; this is not checked.
- How many behaviors of the present path do not match in 4g.

## 7. To be decided

1. Whether sharing the queue only (4.7.1) is right.  Making the present functions generic can be
   considered again in 4h, when the present path moves to `ExpiryQueue`.
2. Whether the FIN of a `Uni` flow, its own FIN starting the wait of `tcp.fin` (1 of 4.7.1), is
   right.

How to handle 4h and 4i is decided from the result of the equality test of 4g.

## 8. Changes of 2026-12-20

"Decided" is a decision of the user, "Confirmed" was tried (not committed), and "Proposal" is a
suggestion.

1. **Names (decided, done).**  See the note before section 1.
2. **Everything starts from YANG (decided).**  The data structures of the configuration are made
   from the YANG model by pyang-rust, and an extension is first written in YANG.  The direction
   of a Layout (`Uni` / `Bi`), which `compile.rs` now works out from the presence of a Reverse
   IE, and the options of items 4 to 7 become leaves of the model, and `compile.rs` reads the
   generated types.
3. **`yang/rsoftflowd.yang` (decided; the file and its leaves are done, the `deviation` is not).**  `goflowd.yang` is renamed to `rsoftflowd.yang`, the
   leaves that are not used are removed, the properties of the Layout are written with
   `augment` of `cacheLayout`, and what cannot be implemented is written with `deviation`
   (`deviate not-supported`).
   - Confirmed with pyang 2.7.1 and pyang-rust 0.2.0: an `augment` of `cacheLayout` generates the
     fields (an `enumeration` becomes a Rust `enum`), and a `deviate not-supported` in the same
     module as the `augment` removes the node from the generated code.  The path has to name the
     choice and the case: `/ipfix:ipfix/ipfix:cache/ipfix:CacheType/ipfix:timeoutCache/`
     `ipfix:timeoutCache/ipfix:cacheLayout` (the case and the container have the same name).
   - pyang-rust does not check `default` (its documentation says so; not tried with the
     generated code).  Until it does, a leaf that is not in the file is `None`, and the code that
     reads it has to apply the default.  Proposal: pyang-rust gets it first (the defaults below
     are the point).
4. **IPv4 in the IPv6 address (decided; done).**  The leaf `ipv4MapIPv6` (boolean, default `true`)
   in `cacheLayout` lets a Layout that has the IPv6 address IEs (`sourceIPv6Address`,
   `destinationIPv6Address`) measure IPv4 packets too: the address is kept as an IPv4-mapped
   address `::ffff:a.b.c.d` (`Ipv4Addr::to_ipv6_mapped()`).  The Layout does not name the IPv4
   address IEs; naming both the IPv4 and the IPv6 address IEs as flow keys never matches a packet
   (confirmed in the source: `extract()` gives no value for the other family, and a missing key
   value makes `process()` count the packet as not matching), so it is an error when the leaf is
   `true`.
   - Done in `extract_with()` (`ExtractOptions`) and in `Plan::new()` of the table, which adds `ipVersion` as the
     last key when the Layout does not name it (it is not exported).
   - The address family is a part of the key whether or not the Layout names `ipVersion`, so an
     IPv6 `::ffff:10.0.0.1` and an IPv4 `10.0.0.1` are two flows.  softflowd does the same: its
     `flow_compare()` compares `af` before the addresses.
   - **To measure only IPv6, set `ipv4MapIPv6` to `false`.**  The default measures IPv4 too,
     which is softflowd compatible and efficient, but differs from a Layout of IPv6 IEs read
     literally.  In a Layout that names only the IPv4 address IEs the leaf has no meaning and is
     ignored (an IPv6 packet is not measured, as now).
   - Relation to the RFCs: the IE `sourceIPv6Address` is defined as the IPv6 source address in
     the IP packet header, and an IPv4 packet has no IPv6 header, so a mapped address in it is not
     defined by the IPFIX information model (we found no text that allows or forbids it, in the
     IANA registry or in the YANG module of RFC 6728; the text of the RFCs was not read in full).
     It is visible only in an export that is not split (item 6).
5. **ICMP type and code as the destination port (decided; done).**  The leaf
   `icmpTypeCodeAsDestinationTransportPort` (boolean, default `true`) in `cacheLayout` lets a
   Layout that has `destinationTransportPort` measure the ICMP and ICMPv6 packets too, with the
   value `type * 256 + code` as the destination port (the NetFlow v1 and v5 way, which keeps the
   Layout small; the present parser already puts them in `dst_port`).  The Layout does not name
   `icmpTypeCodeIPv4` / `icmpTypeCodeIPv6`.  With `false`, an ICMP packet has no value for
   `destinationTransportPort` and is not measured by such a Layout.
   - Done in `extract_with()` (`ExtractOptions`): for ICMP and ICMPv6 packets whose header was
     read, `destinationTransportPort` (11) is `type * 256 + code` and `sourceTransportPort` (7) is
     0 (as softflowd's `packet.c` sets `flow->port[ndx] = 0` and
     `flow->port[ndx ^ 1] = htons((type << 8) | code)`).
   - Relation to the RFCs: the IANA registry defines `destinationTransportPort` as the port of
     the transport protocol header (UDP, TCP, SCTP, DCCP), and the type and code of ICMP have
     their own IEs, `icmpTypeCodeIPv4` and `icmpTypeCodeIPv6`, so this is not defined by the
     IPFIX information model.  It is the NetFlow v5 convention.
6. **Split of the export (decided; done; the place is the Exporting Process).**  What the Cache holds
   together by items 4 and 5 can be exported as it is (the mapped address in the IPv6 IE, the ICMP
   type and code in `destinationTransportPort`), or split by the IEs of the IETF into the four
   Templates IPv4 / IPv6 x ICMP / not ICMP, which tells a collector correctly, as softflowd
   does.  Splitting is done when the Data Records are made (the Cache hands over what it holds),
   so the leaf is under `exportingProcess`, not under `cacheLayout`: a boolean, default `true`.
   The name is not decided (`splitSharedInformationElements` is used as a temporary one).
   It applies to every Cache that the Exporting Process receives from.
7. **Direction (decided).**  The leaf `direction` (`unidirectional` or `bidirectional`) in
   `cacheLayout` decides whether both directions of a conversation are one flow.  The Reverse IE
   no longer decides it.
   - `unidirectional` with a Reverse IE field is not an error: it is warned about in the log
     (once, at start), and the Reverse fields stay in the Template with the value 0, since
     nothing is stored for them.  (RFC 6728 says that a Cache with a Reverse IE MUST generate Data
     Records in accordance with RFC 5103; this case does not.)
   - `bidirectional` with Reverse IE fields: one record for a flow (as now).
   - `bidirectional` without a Reverse IE field: the flow of both directions is exported as one
     record for each direction, as softflowd without `-b` does.  This cannot be written now,
     and the Preset needs it.
   - The checks of the flow key of a bidirectional flow (each key has its counterpart; a key
     whose value differs in the reverse direction is an error) follow `direction`, not the
     Reverse IE.
8. **The Preset (proposal).**  The behavior of the present path is the Layout whose properties are
   all the defaults of items 4 to 7 (`direction` is `bidirectional`), plus the IEs of softflowd, so the equality test of 4g
   compares the present path with that Layout.
9. **Order (proposal).**  Before 4g: (a) what pyang-rust needs first (the `default` of item 3, done by the accessor `<leaf>_or_default()`),
   (b) `rsoftflowd.yang` and the generated types, with `compile.rs` reading them, (c) items 4 to
   7 in the Layout, then 4g.
10. **Rust names (decided).**  RFC 430 and the rules that came later (the Rust API Guidelines, for
   example C-CASE: acronyms are one word; C-GETTER: no `get_` prefix) are followed.  Checked
   only by a pattern search of `generated.rs`: no type or variant with consecutive capitals or
   an underscore, no lower case constant; the treatment of acronyms by pyang-rust is not
   checked.  Names ported from C (`get_pkts_until_template`, `set_pkts_until_template` and so
   on) do not follow C-GETTER; renaming them is a separate patch (proposal).
