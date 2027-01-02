# rsoftflowd Consolidated Design, Specification, and Task List

日本語: [DESIGN.ja.md](DESIGN.ja.md)

Created and consolidated: 2026-12-27 (baseline commit: `8f301be`)

This document **fully consolidates** the following three documents into a single, implementation-ready specification and task tracker (detailed enough for both human maintainers and LLM coding agents):

- Former `doc/deprecated/GOFLOWD-INTEGRATION.en.md` (RFC 6728 / goflowd integration checklist)
- Former `doc/deprecated/GOFLOWD-CACHE-LAYOUT-DESIGN.en.md` (Stage 4: Cache Layout and arbitrary FlowKey selection)
- Former `doc/deprecated/rfc-compliant.en.md` (RFC 7011 compliance comparison and receiver audit)

---

## 1. Project Goals, Current Status, and Design Principles

### 1.1 Goals

The goal of `rsoftflowd` is to **implement the RFC 6728 IPFIX/PSAMP Configuration Data Model**.

- Combine `yang/ietf-ipfix-psamp.yang` (RFC 6728) with `yang/rsoftflowd.yang` (rsoftflowd extensions and `deviation` declarations).
- Generate Rust configuration data structures in `src/config/generated.rs` using `pyang-rust` (`https://github.com/irino/pyang-rust`) via `scripts/gen_config.sh`.
- Output protocols (IPFIX, NetFlow v9/v5/v1, PSAMP) and Information Elements (IEs) strictly follow RFCs and the IANA IPFIX IE registry (`https://www.iana.org/assignments/ipfix/ipfix.xml`, last updated **2026-12-01**).
- `goflowd` (`0b3b256`) serves as a functional reference, while RFCs are the authoritative baseline for behavior.

### 1.2 Current Status (as of 2026-12-27 / `8f301be`)

1. **Cache Layout (Stage 4)**: Stages 4a through **4h** (switching the config-less preset path to Cache Layout, `9a82572`) are complete.
2. **RFC 7011 Compliance**: Mandatory exporter fixes, Template management, collector baseline requirements, and **`-R` Template decoding, transport-session/domain separation, malformed packet discarding/logging, sequence-gap logging, and padding acceptance** (`65721ee`, `b5d7816`, `8f301be`) are complete. `-R` logs each unused IE once (`3703b2c`).
3. **Deferred Transport Extensions**: SCTP reconnection (10.2.4), PMTU discovery (10.3.3), TLS/DTLS (11.1), PR-SCTP (10.1), and future IPFIX over QUIC (`draft-llg-opsawg-ipfix-over-quic`).

### 1.3 Design Decisions

| Item | Decision |
| --- | --- |
| Configuration model (YANG-first) | Define configuration structures, extensions, and unsupported deviations in `yang/rsoftflowd.yang` first, then generate `src/config/generated.rs` via `pyang-rust` |
| Defaults without `--config` | Phase out hardcoded defaults in `src/cache/layout/preset.rs` and derive defaults from `yang/rsoftflowd.yang` `default` statements and `pyang-rust`-generated code |
| Directory layout | Organize modules according to the RFC 6728 UML model. Separate `export.rs`, `run.rs`, etc., currently inside `src/cache/layout/` |
| Legacy path (Stage 4i revised) | Instead of deleting the legacy path, move it into `src/compat/` gated by **`--features softflowd_compat`** |
| `ntopng` | Being a proprietary extension, add `leaf extendedVersion` (`type string`, `default "ntopng"`) in `yang/rsoftflowd.yang`. Export ntopng when `ipfixVersion == 0` and `extendedVersion == "ntopng"` (Section 6.6) |
| PSAMP | Realize PSAMP as part of IPFIX via the combination of selectable IEs and Cache types (`immediateCache`, etc.) |
| CLI vs. config file overlap (A6) | Warn and let the config file override CLI options; options omitted in the config file follow CLI |
| goflowd CLI options | Add via long options while keeping short-option compatibility with `softflowd` (`-c` remains control-socket) |
| Unsupported settings | Never silently ignore; exclude via `deviation` (`deviate not-supported`) or reject at startup |
| `maxFlows` behavior (E5) | `timeoutCache` / `naturalCache` proactively expire flows like `softflowd` (`flowEndReason = 5`). When `permanentCache` is full, drop new flows, log once when full, and count drops in stats |
| IE registry table (F1) | Pre-generate `src/ie/table.rs` from IANA XML using `scripts/gen_ie_table.py` and commit the output (do not generate at build time) |
| Reduced-size encoding (F3) | Disallowed for `isFlowKey` fields; allowed for non-key integers and `float64` (4 octets) |
| Counter overflow protection | Counters are `uint64`. A flow is expired from the Cache when a counter exceeds a watermark (YANG `counterWatermark`, default 99%) of the limit of its exported field (Section 5.5, WP1b2) |
| Non-key packet-derived IEs | Except timestamps and counters, export the value from the first packet (per direction in `Bi`) |
| Packets with missing key values | Not measured in configured Layouts (counted under `Packets not matching the cacheLayout`); only Preset zero-fills missing keys |
| Biflow orientation | Controlled by `cacheLayout/direction` (default `bidirectional`). Normalize keys by value order for a single lookup, keep `initiator` (first packet's side), and orient forward/reverse at export (Preset keeps side 0) |
| goflowd byte compatibility | Not required; porting the functionality is sufficient |
| NetFlow v9 timestamp IEs | For `softflowd` compatibility, restrict NetFlow v9 to **IE 21/22 only** even under `--config` (`150..=157` disallowed, Section 5.6) |
| `flow_lookup` | Support `tree`, `hash-tree` (default), and `hash` only (no `hash+tree` alias, Section 5.7) |
| Stage 4 vs. Stage 5 order | Complete arbitrary FlowKey (Stage 4) before multiple Caches / ExportingProcesses (Stage 5) |
| Prohibition of `unsafe` | Maintain `#![forbid(unsafe_code)]` in `src/lib.rs` |
| Rust naming & docs | Prioritize updating stale doc comments in `src/config/mod.rs` and cleaning up `get_*` / `set_*` names per Rust API Guidelines (WP0). Naming priority: (1) generation from YANG, (2) Rust API Guidelines, (3) keep softflowd names as far as possible |

### 1.4 `goflowd` Bugs Explicitly Not Ported

Confirmed in `goflowd` (`0b3b256`) and intentionally excluded from `rsoftflowd`:

- Using only the first Selector alphabetically per `SelectionProcess` (`packetsource.go`, `config.go`).
- Enabling `promiscuous` whenever the option is present regardless of value (`config.go`).
- Comparing `fragmentIdentification` against the peer's flow label in flow-key equality (`flowkey.go`).
- Inverted interval check in `sampTimeBased` that only matches packets at interval start (`selector.go`).
- Evicting resident flows on cache hash-index collisions (`cache.go`).
- Mismatch between `-config` flag and `-c` in README (`goflowd.go`).

### 1.5 How `pyang-rust` Handles `default` in `src/config/generated.rs`

`scripts/gen_config.sh` generates `src/config/generated.rs` using:

```sh
python3 -m pyang --lax-quote-checks -p yang -f rust-serde \
  yang/ietf-ipfix-psamp.yang yang/rsoftflowd.yang -o src/config/generated.rs
rustfmt --edition 2024 src/config/generated.rs
```

The generated Rust code handles YANG `default` statements as follows:

1. **All fields are generated as `Option<T>`**
   - Leaves omitted in JSON (RFC 7951) deserialize as `None` (no `#[serde(default)]` auto-population).
   - This allows `apply.rs` to distinguish explicitly configured leaves (`Some(v)`) from omitted ones (`None`), enabling CLI override warnings (A6) and preserving CLI values when omitted.
2. **Leaves with YANG `default` get `<field>_or_default(&self) -> T` methods**
   - Currently generated examples (17 methods in `src/config/generated.rs`):
     - `IpfixObservationPoint`: `direction_or_default() -> Direction` (`Both`), `promiscuous_or_default() -> bool` (`false`), `snap_length_or_default() -> i32` (`1518`)
     - `IpfixSelectionProcessSelectorFilterMatch`: `ie_enterprise_number_or_default() -> u32` (`0`)
     - `IpfixSelectionProcessSelectorFilterHash`: `hash_function_or_default() -> String` (`"BOB"`), `ip_payload_offset_or_default() -> u64`, `ip_payload_size_or_default() -> u64`, `digest_output_or_default() -> bool`
     - `IpfixCacheTimeoutCacheCacheLayout` / `IpfixCacheNaturalCacheCacheLayout`: `direction_or_default() -> LayoutDirection` (`Bidirectional`), `ipv4_map_ipv6_or_default() -> bool` (`true`), `icmp_type_code_as_destination_transport_port_or_default() -> bool` (`true`)
     - `IpfixCache*CacheLayoutCacheField`: `ie_enterprise_number_or_default() -> u32` (`0`)
     - `IpfixExportingProcess`: `export_mode_or_default() -> String` (`"parallel"`), `split_shared_information_elements_or_default() -> bool` (`true`)
     - `IpfixExportingProcessDestination{Sctp,Udp,Tcp}Exporter`: `ipfix_version_or_default() -> u16` (`10`), `timed_reliability_or_default() -> u32`, `template_refresh_timeout_or_default() -> u32` (`600`), `options_template_refresh_timeout_or_default() -> u32`
3. **Not checked by `validate()`**
   - `pyang-rust`'s `validate()` checks `range`, `length`, `pattern`, `mandatory`, list keys, `min/max-elements`, duplicate keys, `choice`, absolute `leafref`, and `identityref`.
   - It does not validate `must`, `when`, `if-feature`, `unique`, **`default`**, relative `leafref`, or constraints inside `union`.
4. **Implementation rule**
   - Whenever an omitted setting resolves to its YANG default, **always call `<field>_or_default()`** rather than hardcoding literals.
   - Only inspect `Option<T>` directly where CLI fallback is intended (`apply.rs`).
   - **Replacing `preset.rs`**: Deriving config-less defaults from an empty `Ipfix` struct via `*_or_default()` ensures YANG changes automatically propagate through `scripts/gen_config.sh`.

---

## 2. Directory Structure (Aligned with RFC 6728 UML)

### 2.1 Architecture Diagram

```mermaid
graph TD
    Config["src/config (YANG / pyang-rust)"]
    IE["src/ie (IANA IE Table)"]
    OP["src/observation_point"]
    SP["src/selector (SelectionProcess)"]
    Cache["src/cache (Cache / Queue / Layout)"]
    EP["src/exporter (ExportingProcess)"]
    CP["src/collector (CollectingProcess)"]
    Compat["src/compat (feature = softflowd_compat)"]

    Config --> OP
    Config --> SP
    Config --> Cache
    Config --> EP
    Config --> CP
    IE --> SP
    IE --> Cache
    IE --> EP
    OP --> SP
    SP --> Cache
    Cache --> EP
    Compat -.-> EP
```

RFC 6728 Section 3 multiplicities:

```text
ObservationPoint --0..*--> SelectionProcess --0..1--> Cache --0..*--> ExportingProcess
```

### 2.2 Module Migration Mapping

Currently `src/cache/layout/` mixes export encoding (`export.rs`), execution wiring (`run.rs`), and CLI presets (`preset.rs`). Separate responsibilities as follows:

| Target Module | RFC 6728 Role | Current Location | Action |
| --- | --- | --- | --- |
| `src/config/` | YANG generated types, JSON load, validation, wiring | `generated.rs`, `mod.rs`, `apply.rs`, `pipeline.rs`, `unsupported.rs` | Update stale `mod.rs` doc comments; standardize on `*_or_default()` |
| `src/ie/` | IANA IE registry table & lookup | `ie/mod.rs`, `ie/table.rs` | Regenerate `table.rs` from `2026-12-01` IANA XML |
| `src/observation_point/` | ObservationPoint (pcap / offline capture input) | Input init part of `capture.rs` | Split out ahead of multi-input support (Stage 6) |
| `src/selector/` | SelectionProcess (chained selectors & stats) | `selector/mod.rs`, `selector/protocol_names.rs` | Keep; extend D5 stats output and `filterHash` `digestOutput` |
| `src/cache/` | Cache engine, `ExpiryQueue`, runtime loop | `cache/mod.rs`, `cache/queue.rs`, `cache/layout/run.rs` | Move `layout/run.rs` cache orchestration into `cache/` |
| `src/cache/layout/` | CacheLayout compilation, extraction, pairs, table | `compile.rs`, `extract.rs`, `pairs.rs`, `table.rs` | Keep only Layout-specific compilation, extraction, and table logic |
| `src/exporter/` | ExportingProcess (IPFIX / v9 / v5 / v1 / ntopng) | `exporter/*.rs`, `cache/layout/export.rs` | Move `cache/layout/export.rs` into `exporter/layout.rs` |
| `src/collector/` | CollectingProcess (`--collector`, `-R`) | `collector.rs`, `collector_cli.rs` | `-R` Template decoding done; map to YANG `collectingProcess` later |
| `src/compat/` | `softflowd`-compatible legacy path | Legacy `flow.rs`, `expire.rs`, legacy `exporter/` path | Isolate under **`#[cfg(feature = "softflowd_compat")]`** |
| `src/cache/layout/preset.rs` | Default Layout for config-less mode | `cache/layout/preset.rs` | Phase out in favor of `yang/rsoftflowd.yang` defaults |

---

## 3. Consolidated Task Matrix (RFC 6728 Components A–H)

Legend: **Done** / **Partial** / **Parts** (building blocks exist, not wired) / **Todo** / **Deferred** / **Excluded** (out of scope; rejected via `deviation` or error).

### A. Configuration Loading, Validation, and Defaults

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| A1 | JSON (RFC 7951) parsing | `load()` in `src/config/mod.rs` | Done |
| A2 | Type, mandatory, leafref checks | `pyang-rust` `validate()` | Done |
| A3 | Constraints outside `validate()` | `when` on `exportInterval` checked; add more as features expand | Partial |
| A4 | Reject unsupported settings | `deviation` in `yang/rsoftflowd.yang` + `src/config/unsupported.rs` | Done |
| A5 | Applying `default` | Section 1.5; standardize on `*_or_default()` and migrate `preset.rs` defaults into `rsoftflowd.yang` | Partial |
| A6 | CLI interaction rules | Warn and prefer config file; omitted items follow CLI (`src/config/apply.rs`) | Partial |

### B. Connections (N-to-N)

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| B1 | Path construction by references | `src/config/pipeline.rs`; a SelectionProcess without `cache` is not used (warning), a Cache without `exportingProcess` only measures and counts (WP8b) | Done |
| B2 | 1 ObservationPoint → N SelectionProcesses | In parallel, not chained (WP8b) | Done |
| B3 | N ObservationPoints → 1 SelectionProcess | Selector instances (Selection Sequence) per ObservationPoint (WP9) | Done |
| B4 | N SelectionProcesses → 1 Cache | RFC 6728 section 3.1; a packet selected by several is counted once for each (warning) (WP8b) | Done |
| B5 | Multiple Caches | Flow table, expiry, statistics and export state per Cache (WP8b) | Done |
| B6 | 1 Cache → N ExportingProcesses | Destinations, version, Template state, sequence numbers and source addresses per ExportingProcess (WP8a, `src/exporter/process.rs`); needs a `cacheLayout` | Done |
| B7 | Observation Domain separation | A flow table and export state per (Cache, `observationDomainId`) (`MUST`, WP9) | Done |

### C. ObservationPoint

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| C1 | Single `ifName` | Overrides `-i` (prepends `0:` if name contains `:`) | Done |
| C2 | Several `ifName`, several ObservationPoints | Captured together; several `offlineFile` are read in time order (WP9) | Done |
| C3 | `offlineFile` (goflowd ext) | Overrides `-r` (takes precedence over `ifName`) | Done |
| C4 | `promiscuous` (goflowd ext) | Overrides `-N` (YANG default `false`) | Done |
| C5 | `snapLength` (goflowd ext) | Overrides `-C` (YANG default `1518`) | Done |
| C6 | `observationDomainId` | Written to v9 / IPFIX headers | Done |
| C7 | `direction` | `ingress` / `egress` warns and observes both directions | Todo |
| C8 | `ifIndex` | Excluded via `deviation` (`-i idx:if` sets output index only) | Excluded |
| C9 | `maxObservingPackets` (goflowd ext) | Unused even in `goflowd` | Excluded |
| C10 | `pcapgoImplementation` (goflowd ext) | Removed from `rsoftflowd.yang` | Excluded |
| C11 | `entPhysicalName` / `entPhysicalIndex` | Assumes ENTITY-MIB | Excluded |

### D. SelectionProcess

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| D1 | `selectAll`, `sampCountBased`, `sampTimeBased`, `sampRandOutOfN`, `sampUniProb` | `src/selector/mod.rs` | Done |
| D2 | `filterMatch` | Major IEs supported; `ieEnterpriseNumber != 0` unsupported. **Goal**: support the union of fields that can be flow keys in both softflowd and goflowd | Partial |
| D3 | `filterHash` | BOB hash with the IPv4 flags+offset as on the wire (RFC 5475 bits 32–63). Matches regardless of VLAN tag presence; handles Ethernet MPLS (`0x8847`) frames targeting inner IP packets. A shorter IP payload gives what it has (or the header fields only) to the hash (RFC 5476 section 6.5.2.6 and `ipPayloadSize` of RFC 6728, over the "cannot be applied" of RFC 5475 section 7.2). The payload ends at the IPv4 Total Length / IPv6 Payload Length, without link layer padding. A packet cut by `snapLength` can get a value that differs from that of an Observation Point that captures it whole. Errors if `ipPayloadSize > 116`. `digestOutput` pending PSAMP (E1) | Partial |
| D4 | Chained Selectors in config order | `SelectionProcess::select` | Done |
| D5 | Selector stats (`packetsObserved`, `packetsDropped`) | Exported as Selection Sequence Statistics (10b2-3); not shown in the statistics text | Partial |

### E. Cache

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| E1 | `immediateCache` (PSAMP) | One record of the `cacheLayout` IEs per packet, including `observationTime*` 322–325 (WP10b). Packet sections (312–315), `digestHashValue`, `selectionSequenceId` and the Report Interpretation are done; so are the MPLS sections (316, 317) | Done |
| E2 | `timeoutCache` | Ignores TCP FIN/RST (`tcp.rst=0`, `tcp.fin=0`) | Done |
| E3 | `naturalCache` | TCP FIN/RST expiry with grace period | Done |
| E4 | `permanentCache`, `exportInterval` | The flows stay and are exported periodically; a full Cache takes no new flow, logs it once and counts it (WP10c) | Done |
| E5 | `maxFlows` | Overrides `-m`; proactive eviction (`flowEndReason = 5`) | Done |
| E6 | `activeTimeout`, `idleTimeout` | In seconds (`0` = infinite); falls back to CLI/defaults | Done |
| E7 | Cache state (`activeFlows`, etc.) | Handle together with E8 | Excluded |
| E8 | Statistics and control socket per Cache | With several Caches, each part is under a `Cache "name":` line (WP8b) | Done |

### F. Cache Layout & FlowKey (Stage 4: 4a–4h Done, 4i Revised Todo)

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| F1 | IE registry table | `src/ie/table.rs` currently `2019-07-25` (460 entries). **Todo**: regenerate from `https://www.iana.org/assignments/ipfix/ipfix.xml` (`2026-12-01`) | Done (update pending) |
| F2 | `ieName` / `ieId` resolution | `src/cache/layout/compile.rs` | Done |
| F3 | `ieLength` | Reduced-size encoding (non-key ints, float64→4B). Expiry by watermark and before overflow is implemented (Section 5.5) | Partial |
| F4 | Arbitrary `isFlowKey` | Packets missing a key field are not measured (`not_matching`); Preset zero-fills | Done |
| F5 | Non-key fields | Counters, timestamps, TCP flags, first-packet values | Done |
| F6 | Dynamic Template / Data Record generation | IPFIX & NetFlow v9 (v9 timestamps restricted to IE 21/22, Section 5.6); move `cache/layout/export.rs` to `exporter/` | Done (move pending) |
| F7 | Direction handling | `cacheLayout/direction` (`unidirectional` / `bidirectional`, default `bidirectional`) | Done |
| F8 | Reverse IEs (PEN 29305) | Validated & exported; `isFlowKey` disallowed; `unidirectional` warns (0). Audit results in Section 5.8 (non-compliance: WP6) | Partial |
| F9 | `ipv4MapIPv6` | `cacheLayout` leaf (default `true`); stores IPv4 as `::ffff:a.b.c.d` with implicit trailing `ipVersion` key | Done |
| F10a | `icmpTypeCodeAsDestinationTransportPort` | `cacheLayout` leaf (default `true`); stores `type * 256 + code` in `destinationTransportPort` and 0 in `sourceTransportPort` | Done |
| F10b | `splitSharedInformationElements` | `exportingProcess` leaf (default `true`); splits into 4 Templates (IPv4/IPv6 × ICMP/non-ICMP) | Done |
| F11 | Enterprise-specific IEs | Needs definition mechanism (except Reverse PEN 29305 and proprietary extensions) | Excluded |
| 4h | Switch config-less path to preset Cache Layout | Completed in commit `9a82572` | Done |
| 4i (rev) | Isolate legacy path into `src/compat/` | Retain behind `--features softflowd_compat` (WP1a) | Done |

### G. ExportingProcess

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| G1 | `udpExporter` / `tcpExporter` | Overrides `-n`, `-P`; single protocol across destinations | Done |
| G2 | `sctpExporter` | Wired to `-P sctp`; PR-SCTP & multi-homing deferred | Partial |
| G3 | `ipfixVersion` | Overrides `-v` (default 10); add `0` + `extendedVersion == "ntopng"` in G15 | Done |
| G4 | `exportMode`: `parallel` / `loadBalancing` | Overrides `-l` | Done |
| G5 | `exportMode` `fallback` | `src/exporter/failover.rs` (WP10d). Differences from RFC 6728 in 6.17 | Done |
| G6 | `sourceIPAddress` | Overrides `-e`; must match across destinations | Done |
| G7 | `ifName` / `ifIndex` (egress) | `-S` (UDP only) | Parts |
| G8 | `templateRefreshPacket`, `templateRefreshTimeout` | Applied for UDP (default 16 packets / 600s); idle resend implemented | Done |
| G9 | `sendBufferSize` | `SO_SNDBUF` of the export sockets, limited by the OS (WP10d); not used by `ntopng` | Done |
| G10 | `maxPacketSize` | Convert `--max-l4-payload-size` by adding IP (v4/v6) + UDP header sizes; used by Layout v1/v5 export | Done for v1 / v5 (WP1c1) |
| G11 | `rateLimit` | A token bucket per destination (`src/exporter/pacer.rs`, WP10d). Filled every 1 ms; it holds 10 ms of the rate, or one message when larger. The queue holds one second; further messages are dropped and counted as failures (IPFIX sequence numbers advance). Messages with a Template are not dropped. With `-r` the input waits instead. The rest is sent at the rate before the program ends. Send errors after queueing are only logged (the first one) | Done |
| G12 | `options` / `optionsTemplate*` | `selectionSequence` / `selectionStatistics` / `accuracy` of `options`; the other `optionsType`s and `optionsTemplate*` are not done | Partial |
| G13 | `fileWriter` (RFC 5655) | Excluded via `deviation` | Excluded |
| G14 | `transportLayerSecurity` | Deferred (Section 4 & WP11) | Deferred |
| G15 | `ntopng` extension | `extendedVersion` added to `yang/rsoftflowd.yang` (WP4a); connected to export via `--config` (WP4b) | Done |
| G16 | `quicExporter` (future) | `draft-llg-opsawg-ipfix-over-quic` (WP12) | Deferred |

### H. CollectingProcess & Miscellaneous

| ID | Item | Status & Details | State |
| --- | --- | --- | --- |
| H1 | `collectingProcess` | The `udpCollector` of `-R` (`localPort`, `receiveBufferSize`) is supported (WP10a); `--collector` and the rest are excluded (WP10) | Partial |
| H2 | Operational state (`config false`) | Requires NETCONF or similar management interface | Excluded |
| H3 | Reload on SIGHUP | Logs only | Excluded |

---

## 4. RFC 7011 Compliance, Receiver Audit, and Future Transports

Baseline: RFC 7011 (§3–10.1 re-checked 2026-12-25; receiver §8–10 updated 2026-12-27; §11, §12 and the receiver side of §6.1.6 and §6.1.9 audited 2026-12-28 (Section 4.6); §10.2+ not yet re-audited). Legend: ○ Compliant / △ Partial / × Non-compliant / ― Out of scope / ? Unchecked.

### 4.1 Policy and Completed Items

- `rsoftflowd` (Rust) is a superset of `softflowd` (C).
- RFC items specified as SHOULD leave default behavior unchanged while allowing selection via options.
- **`-R` Template decoding (§8, §9)**: Completed (`65721ee`). Sequence-gap logging (`b5d7816`), session/domain isolation, malformed-message discarding/logging, and padding acceptance updated to ○ (`8f301be`). `-R` logs each unused IE once (`3703b2c`).
- **512-octet limit handling (Done)**: Initial C message (header + Templates + Options) reaches 420B (default), 484B (`-b`), or 644B (`-x 10 -b`); oversized Templates are split across messages. Default stays 1428; warn when > 512 is specified for IPFIX over UDP.
- **Deferred Rust-only Transport Items** (favoring pure-Rust crypto dependencies and avoiding OpenSSL where possible):
  - SCTP reconnection (10.2.4)
  - PMTU discovery (10.3.3): consider reusing PMTUD mechanisms from existing QUIC implementations.
  - TLS 1.2+ / DTLS 1.2+ (11.1, per RFC 8996 deprecating TLS 1.0/1.1 & DTLS 1.0; TLS via `rustls`, DTLS investigating pure-Rust options).
  - PR-SCTP (10.1, requires `#![forbid(unsafe_code)]`-compatible mechanism).
  - IPFIX over QUIC (`draft-llg-opsawg-ipfix-over-quic-04`, Section 6.14).

### 4.2 Exporter & Message Format (RFC 7011 §3–8, §10–12)

| Sec | Requirement | Strength | Status | Notes |
| --- | --- | --- | --- | --- |
| 3.1 | Version=10, Length=total message bytes | Def | ○ | |
| 3.1 | Export Time = departure time | Def | △ | `-a` uses last packet timestamp (intentional compatibility) |
| 3.1 | Sequence Number = cumulative Data Records (incl. Options, excl. Templates) | Def | ○ | Per destination under `-l` |
| 3.1 | Observation Domain ID default 0 | SHOULD | ○ | |
| 3.2 | Include PEN when Enterprise bit = 1 | MUST | ○ | Used for Reverse IEs |
| 3.3.1 | Do not mix record types in one Set | MUST NOT | ○ | |
| 3.3.1 | Zero padding shorter than shortest record | MUST | ○ | |
| 3.3.2 | Set IDs: 2, 3, >= 256 | Def | ○ | |
| 3.4.1 | Unique Template IDs >= 256 | Def | ○ | 256, 1024, 1025, 2048, 2049, 3072; Layouts start at 512 |
| 3.4.2 | Scope Field Count != 0 | MUST NOT | ○ | 1 field (`meteringProcessId`) |
| 4.1–4.4 | Standard Options Templates | MAY | ― | Proprietary Options emitted |
| 5.1 / 5.2 | Export Time 32-bit UNIX sec (mod $2^{32}$) | Def / SHOULD | ○ | |
| 6.1.1 / 6.1.2 | Network byte order for integers/addresses | MUST | ○ | |
| 6.1.6 | Do not emit invalid UTF-8 strings | MUST NOT | ○ | Truncated at char boundaries (`2f80d5a`) |
| 6.1.9 | Microsecond NTP format; low 11 frac bits = 0 | Def / SHOULD | ○ | `8aa099e` |
| 6.2 | No reduced-size encoding on timestamps | MUST NOT | ○ | |
| 7 | Variable-length IEs | ― | ― | Unused |
| 8 | Send Templates before Data | SHOULD | ○ | Templates precede Data in same message |
| 8 | Co-locate Options Template with related Template | SHOULD | △ | May split when max size is small |
| 8.2 | Data Export Time not earlier than Template | MUST NOT | ○ | |
| 8.3 | Ordered reliable SCTP Templates | MUST | ○ | |
| 8.4 | Periodic UDP refresh (16 msg / 600s default, incl. idle), configurable, initial repeats, no Withdrawal on UDP | MUST / SHOULD / MUST NOT | ○ / △ | `--template-refresh-packets`, `--template-refresh-seconds`, `--template-initial-count` |
| 10 | Receive up to 65535 octets | MUST | ○ | `90010ea` |
| 10.1 | SCTP with PR-SCTP | MUST | Deferred | SCTP works without partial reliability |
| 10.1 | Default port 4739 / configurable | Desc / MUST | ○ | Default 4739 when omitted in `-n` |
| 10.2.2 | Reflect dropped records in sequence number | MUST | △ | Counts failures per destination (except `-l`) |
| 10.2.4 | Reconnect SCTP after disconnect | SHOULD | Deferred | Connects at startup only |
| 10.3.2 | UDP checksum | MUST | ○ | OS default (unverified) |
| 10.3.3 | PMTU discovery / max 512 octets if unknown | MUST / SHOULD | Deferred / △ | Default 1428; configurable down to 512 with splitting |
| 10.4.1 | Count dropped records over TCP | MUST | △ | Per destination; not reported to Collector; PSAMP uncounted |
| 11.1 | TLS (TCP) / DTLS (UDP, SCTP) | MUST | Deferred | Unimplemented |
| 11.2–12 | Authentication, mitigations, privacy, management | ― | △ | Section 4.6 |

> Also fixed: `-A nano` emits IE 156/157 (`ca6edf7`); received Length validation (`0c2abc4`).

### 4.3 Receiver Audit (`--collector` / `rsoftflowd_collector` and `-R`)

Rows marked `Exec` were verified by sending crafted messages to all three implementations (C / C++ / Rust) with identical results (`-R` updated 2026-12-27, `8f301be`). Rows marked `Code` are from source inspection only.

| Sec | Requirement | Strength | collector | `-R` | Check | Status & Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 8 | Retain and apply received Templates | MUST | ○ | ○ | Exec | `-R` drops Data arriving before its Template |
| 8 | Isolate Templates per Transport Session | MUST NOT | ○ | ○ | Exec | IPFIX: addr+src port; v9: addr+Source ID |
| 8 | Isolate Templates per Observation Domain | MUST | ○ | ○ | Exec | |
| 8 | Do not assume Template & Data share a message | MUST NOT | ○ | ○ | Exec | |
| 8 | Handle duplicate IEs in a Template properly | MUST | △ | △ | Code | Last occurrence overwrites earlier ones |
| 8.4 | Ignore UDP Template Withdrawals | MUST | ○ | ○ | Exec | |
| 8.4 | Replace changed Template with same ID | MUST | ○ | ○ | Code | |
| 8.4 | Template lifetime expiration | MAY | ― | ― | Code | |
| 9 | Listen for Exporters | MUST | ○ | ○ | Exec | UDP only |
| 9 | Record unknown IEs | MUST | ○ | ○ | Exec | `collector` prints them in column `x`; `-R` warns once per unused IE (`3703b2c`) |
| 9 | Accept padding | MUST | ○ | ○ | Exec | |
| 9 / 10.3.2 | Log sequence gaps & reordering | SHOULD | △ | ○ | Exec | `collector` uses `--log-sequence-gaps` (off by default); `-R` always logs (`b5d7816`) |
| 9.1 | Discard malformed messages | MUST | ○ | ○ | Exec | Discards entire message on inconsistent lengths |
| 9.1 | Log malformed messages | SHOULD | ○ | ○ | Exec | `collector` to stderr; `-R` via logger |
| 9.3 | Accept Data without Template | SHOULD | ○ | ○ | Code | Drops that Set |
| 3.4.2.1 | Support specified scope IEs | SHOULD | △ | ― | Code | `systemInitTimeMilliseconds` only; `-R` ignores Options Data |
| 5.2 | Interpret timestamp wraparound via current date | SHOULD | × | × | Code | Uses raw value |
| 10 | Handle up to 65535 octets | MUST | ○ | ○ | Code | |
| 10.1 | Listen using PR-SCTP | MUST | × | × | Code | UDP only (deferred) |
| 10.1 | Default port 4739 / configurable | Desc / MUST | ○ / ○ | ― / ○ | Exec | `-R` requires explicit port |

### 4.4 Next Small Candidates, Open Gaps, Unverified Items, and Known Issue

- **Small next candidates**:
  1. **Log unused/unknown IEs in `-R`** (RFC 7011 §9, `MUST`, done in `3703b2c`).
  2. **Increase `-R` receive socket buffer (`SO_RCVBUF`)** to reduce burst packet drops (`collector` uses 4 MiB).
  3. **SCTP reconnection after disconnect** (RFC 7011 §10.2.4, `SHOULD`, ×, Rust & C — tracked in deferred transport WP11, noted as small candidate).
- **Known pre-existing issue**:
  - Sending 120 messages back-to-back with 1428-octet limit to `-R` only ingests ~90 flows, whereas spacing them out ingests all 120. Indicates socket `SO_RCVBUF` overflow.
- **Unimplemented**:
  - Receiver: PR-SCTP (`MUST`, deferred), duplicate IEs in Template (`MUST`, △), scope IEs (`SHOULD`, △), timestamp wraparound (`SHOULD`, ×), `-R` burst drops.
  - Exporter: TLS/DTLS (`MUST`, ×, deferred), PR-SCTP (deferred), PMTU discovery (deferred), dropped-record accounting (`MUST`, △), SCTP reconnect (`SHOULD`, ×, deferred).
- **Unverified**:
  - PSAMP tests in `tools/softflowd_test*.py` and `test_d47_*`.

### 4.5 Evaluation of `rtc-dtls` as DTLS Candidate (checked 2026-12-27)

Evaluated `https://docs.rs/rtc-dtls/latest/rtc_dtls/` (`rtc-dtls` v0.21.5, released 2026-12-22, `webrtc-rs/rtc`):

| Aspect | Findings | Assessment & Caveats |
| --- | --- | --- |
| License | `rtc-dtls` itself is **`MIT/Apache-2.0`** (compatible with `BSD-2-Clause`) | Default `crypto-ring` pulls `ring` (ISC/OpenSSL composite, C/asm); `crypto-aws-lc-rs` pulls `aws-lc-rs` (Apache-2.0/OpenSSL, C/asm + CMake). `Arc<dyn RTCCryptoProvider>` allows plugging a custom provider |
| `unsafe` usage | Neither `rtc-dtls/Cargo.toml` nor `rtc-dtls/src/lib.rs` declares `#![forbid(unsafe_code)]` | `rsoftflowd`'s `#![forbid(unsafe_code)]` is crate-local so builds succeed, but dependencies (`ring`, `aws-lc-rs`, `rkyv`) contain `unsafe`. Audit `rtc-dtls` itself with `cargo-geiger` before adoption |
| Records of differences from C | Differences kept on purpose: "Differences from the C version" in `README.md` / `README.ja.md`. Open differences and remaining work: the progress table of this document. History of fixes: git log. `doc/deprecated/` is for reference only and is not updated |
| Scope of configuration | As a rule, every option that softflowd accepts can be set in YANG (an extension in `yang/rsoftflowd.yang` where the standard has none) |
| Architecture & versions | **Sans-I/O** (`endpoint::Endpoint`), **DTLS 1.2 (RFC 6347) & DTLS 1.3 (RFC 9147)** | No sockets/timers; fits existing `poll()` loop cleanly. Complies with RFC 8996 (deprecating DTLS 1.0) and supports DTLS over SCTP (WebRTC DataChannel heritage) |
| MSRV | `webrtc-rs/rtc` workspace sets **`rust-version = "1.89"`** | `rsoftflowd/Cargo.toml` is currently `1.88` (`rust-toolchain.toml` is `1.91.1`); adopting `rtc-dtls` requires bumping `rust-version` to `>= 1.89` in its own patch |

---

### 4.6 Audit of RFC 7011 §11–12 and Receiver-side §6.1.6 / §6.1.9 (2026-12-28)

Checked by reading the source against the RFC text (nothing was run).

| § | Requirement | Level | Verdict | Current state |
| --- | --- | --- | --- | --- |
| 6.1.6 receive | Detect and ignore ill-formed UTF-8 string values | SHOULD | ― | The collector never decodes a string IE as text (number or hex output); `-R` uses no string IE. A check is needed if text output is added |
| 6.1.9 receive `-R` | Ignore the low 11 fraction bits of dateTimeMicroseconds | MUST | ○ | `psamp.rs` masks them for `observationTimeMicroseconds` (324) before the conversion (WP6a) |
| 6.1.9 receive collector | Same | MUST | ○ | `collector` masks the low 11 bits of IE 154 / 155 and the other dateTimeMicroseconds elements (WP6b) |
| 11.1 | Secure IEs that carry end-user payload | SHOULD | △ | PSAMP sends frames in clear text; a dedicated network is needed |
| 11.2 / 11.3 | TLS / DTLS, mutual authentication, certificate verification | MUST (when used) | ― | Not implemented (WP11). Mutual authentication, DNS-ID and verification against authorized certificates are required; no SSL, and TLS 1.2 or later (RFC 8996) |
| 11.4 | State and rate limits in the collector | MAY | ― | No limit on stored Templates. A limit, if added, SHOULD be configurable |
| 11.5 | Keep UDP without DTLS on a dedicated network | SHOULD | ― | Operational |
| 11.6 | Detect insertion and loss by sequence numbers | MUST | △ | `-R` always logs; the collector only with `--log-sequence-gaps` |
| 11.6 | Detect and log TCP / SCTP resets | SHOULD | △ | Send failures are counted as dropped, not logged as a reset |
| 11.7 | Check the consistency of Message / Set lengths | Description | ○ | §9.1 in Section 4.3 |
| 11.8 / 12 | Privacy and management | ― | ― | No normative requirement on the implementation |

All 32 Fraction bits of `dateTimeNanoseconds` are significant; the rule to ignore the bottom 11 bits applies to `dateTimeMicroseconds` only.

## 5. Cache Layout & Arbitrary FlowKey Specification (Stage 4)

### 5.1 One Cache, Multiple Layouts

A Cache holds a sequence of Layouts; each packet enters the first Layout for which all key fields extract a value.

- With `--config`: builds 1 Layout from `cacheLayout` (`NotMatching` if any key is missing).
- Without `--config` (Preset): builds the 4 template-equivalent Layouts (ICMPv4, ICMPv6, IPv4, IPv6) with `zero_missing_keys = true`.

### 5.2 Direction Modes and Biflow `initiator`

| Case | `TableMode` | `RecordMode` | Forward Direction |
| --- | --- | --- | --- |
| Configured, `unidirectional`, no Reverse | `Uni` | `Split` (1 record) | As observed |
| Configured, `unidirectional`, with Reverse | `Uni` | `Single` (startup warning; Reverse=0) | As observed |
| Configured, `bidirectional`, with Reverse | `Bi` | `Single` | First packet's side (`initiator`) |
| Configured, `bidirectional`, no Reverse | `Bi` | `Split` | First packet's side (`initiator`) |
| Preset, no `-b` | `Bi` | `Split` | Lower address side (side 0) |
| Preset, `-b` | `Bi` | `Single` (ICMP uses `Split`) | Lower address side (side 0) |

**In-table normalization (`src/cache/layout/table.rs`)**:
- Compare directional Key Field pairs (`src/cache/layout/pairs.rs`) in order: IP `(8, 12)` / `(27, 28)` → ports `(7, 11)` / `(180, 181)` / `(182, 183)` → MAC `(56, 57)`; lower side becomes side 0. All-equal packets map to side 0 (reverse remains 0).
- Single lookup with normalized key; `initiator` is stored on creation and swapped during export if `initiator == 1` (Preset always exports side 0 as forward).

### 5.3 Reverse IEs (PEN 29305) & Validation (`compile.rs`)

- If both `ieName` and `ieId` are present, they must match in the IE table; omitting both is an error.
- `ieEnterpriseNumber` must be `0` or `29305`. Duplicate IEs (distinguishing Reverse) are rejected. Zero key fields aggregate the entire Cache into 1 flow.
- Reverse IEs cannot be `isFlowKey`, cannot be `WHOLE_FLOW` (`10, 14, 21, 22, 61, 136, 150..=157`), and cannot be directional key pairs.
- Non-paired keys allowed in `Bi` are strictly `SAME_IN_BOTH_DIRECTIONS` = `[4, 58, 60]`. Direction-varying keys (ICMP type/code, `ipClassOfService`, `flowLabelIPv6`, `fragmentIdentification`, etc.) error in `Bi`.
- When `ipv4MapIPv6 = true`, mixing IPv4 and IPv6 address IEs errors; `ipVersion` (60) is appended implicitly as a non-exported trailing key if absent.

### 5.4 Supported IEs (`src/cache/layout/extract.rs`)

- **Key or non-key**: `4, 5, 7, 8, 11, 12, 27, 28, 31, 32, 54, 56, 57, 58, 60, 139, 176..=179, 180..=183, 193, 195, 196`.
- **Non-key only (`AGGREGATES`)**: `1, 2, 6, 10, 14, 21, 22, 61, 136, 150..=157`. MPLS stack labels (`70..=79`) use 3 octets (`softflowd` compatibility).
- **Extraction rules**: IPv4/IPv6 IEs require matching IP version; ports (7, 11) require TCP/UDP/DCCP/SCTP (or ICMP when `icmpTypeCodeAsDestinationTransportPort=true`); 180/181 UDP only; 182/183 TCP only; `vlanId` (58) uses innermost tag (0 if untagged); MAC is 0 on non-Ethernet; `fragmentIdentification` (54) is 0 if IPv6 lacks Fragment header.

### 5.5 Counters and Reduced-size Encoding (`u64`, Expiry by Watermark)

- The widest IANA/IPFIX counter is `uint64` (8 octets). `octets` / `packets` of `LayoutFlow` are **`[u64; 2]`**.
- The `limit` of a counter comes from the smallest field length of the non-key IE `1` / `2` of the Layout ($2^{8n}-1$ for length `n`).
- The watermark is `floor((limit + 1) × counterWatermark / 100)`, computed once at startup in `u64` integer arithmetic (the fraction is cut off, and the result is not above `limit`); comparisons at run time are in `u64` too.
- The order of checks:
  1. A single packet larger than `limit` is `Outcome::TooLarge`.
  2. If adding would exceed `limit`, expire the flow first and start a new one with this packet (needed for short fields, where 1% is less than a packet).
  3. If the value after adding exceeds the watermark, expire the flow including this packet (`ExpiryReason::OverBytes`, `flowEndReason` lack of resources).
- With `counterWatermark: 50`, a 4-octet counter expires above $2^{31}$, as softflowd does. 100 expires only when the limit would be exceeded.
- The unit tests (`table.rs`) cover the limit of each length from 1 to 8 octets, the counter of the second side in `Bi`, and that a packet that does not fit leaves the existing flow unchanged.
- Other expiry rules (`ExpiryQueue<Arc<[u8]>>`, `src/cache/queue.rs`):
  - In `Uni`, the FIN of one direction starts the `tcp.fin` wait (an RST of either works). `Bi` needs both FINs.
  - Without `protocolIdentifier` in the key, only the active and general timeouts apply.
  - Per-protocol statistics are written only when the Layout has `protocolIdentifier`.

### 5.6 NetFlow v9 Timestamp IEs (Restricted to IE 21/22)

- **Decision**: For `softflowd` compatibility, **restrict NetFlow v9 timestamp IEs to `21` (`flowEndSysUpTime`) and `22` (`flowStartSysUpTime`) even under `--config`**.
- **Code alignment**:
  - `src/cache/layout/preset.rs` and `src/exporter/export_template.rs` already emit IE `21/22` only for `version == 9`.
  - `src/cache/layout/export.rs` L36–42 sets `NETFLOW9_ALLOWED_ABOVE_LAST = [136, 139]`, rejecting `150..=157` in NetFlow v9. **Keep this restriction** and add an explicit rejection test for `--config` NetFlow v9 Layouts containing `150..=157` (WP1e).

### 5.7 `flow_lookup` Current State and Specification (`tree` / `hash-tree` / `hash`)

- **Current state**:
  - Legacy path (`src/flow.rs`, `src/capture.rs`, `src/expire.rs`): implements `FlowLookupMode` (`Tree`, `HashTree`, `Hash`) via `-F` / `--flow-lookup` strings **`"tree"`, `"hash-tree"` (default), `"hash"`**. `Hash` evicts resident flows on `flow_slots` hash collisions.
  - Layout path (`src/cache/layout/table.rs`): follows `-F` or `flowLookup` of the Cache (WP1e2). The table is a `HashMap`; only `hash` has a slot table.
- **Target specification**:
  - Allowed values: **`tree`**, **`hash-tree`** (default), **`hash`** (no `hash+tree` alias).
  - Add `flowLookup` (`enumeration { enum tree; enum hash-tree; enum hash; }`, `default hash-tree;`) to `yang/rsoftflowd.yang` (WP1e).
  - In `LayoutFlowTable`: reuse the implementation of `src/flow.rs`. The table is a `HashMap` in every mode; they differ in the number of slots (1 for `tree`, at least `max_flows` for `hash-tree`, a power of two of at least twice `max_flows` for `hash`, at most $2^{24}$), and only `hash` expires the resident flow (to `pending`) on a slot collision. The slot comes from the key bytes with the hasher of `src/flow.rs`.

### 5.8 Audit against RFC 5103 (2026-12-28)

| § | Requirement | Level | Verdict | Current state |
| --- | --- | --- | --- | --- |
| 4 | Source / destination directional keys define the Biflow direction | Definition | ○ | Six pairs in `pairs.rs`. The MAC pair is 56 / 57 (softflowd compatible); 80 / 81 are not supported |
| 4 | No Reverse IE in a record without a directional key | MUST NOT | ○ | `compile.rs` rejects a Reverse IE without a directional key (WP6a) |
| 4 | The receiver drops and logs such illegal records | SHOULD | ○ | `collector` drops and logs a Biflow record without a source or destination element (WP6b) |
| 4 | Uniflows have no Reverse IE (counters only are allowed) | SHOULD | △ | In `unidirectional`, non-counter Reverse IEs also only warn and are 0 |
| 5.1 | The initiator is the Source | SHOULD (when needed) | ○ | `bidirectional` uses the side of the first packet; after an active timeout, that of the next packet |
| 5.2 | The endpoint outside the perimeter is the Source | SHOULD (at a perimeter) | ― | No way to configure it |
| 5.3 | An arbitrary direction is consistent, also over active timeouts | SHOULD | ○ | The preset takes the side with the lower value as forward |
| 6.1 | Enterprise bit and PEN 29305 | Definition | ○ | `export.rs` (unit tests) |
| 6.1 | No reverse of a non-reversible IE | MUST NOT | ○ | Identifier IEs, `paddingOctets` and `biflowDirection` are errors as unsupported IEs (run) |
| 6.2 | PEN 29305 does not cover enterprise-specific IEs | Definition | ○ | `ieEnterpriseNumber` is 0 or 29305 only |
| 6.3 | `biflowDirection` (IE 239) | MAY | ― | Not supported; the method is known out of band from the configuration |

Rejecting Reverse time IEs and Reverse directional-pair IEs is a limitation of this implementation, stricter than the RFC.

## 6. Remaining Work Packages (Tracker & Detailed Specifications)

Mark `[ ]` → `[x]` and record the commit hash in `Commit` as each WP lands.

### 6.1 Progress Tracking Table

The order of the table, from the top, is the recommended order of implementation.

| Status | WP | Summary | Primary Files | Commit |
| --- | --- | --- | --- | --- |
| [x] | 4a–4h | IE table, extraction, validation, Layout table, dynamic export, preset switch | `src/ie/`, `src/cache/layout/` | `9a82572` |
| [x] | R1 | `-R` Template decoding, unknown skip, session isolation, sequence gaps | `src/collector.rs`, `src/capture.rs` | `65721ee`..`8f301be` |
| [x] | **WP0** | **High priority**: refresh stale `src/config/mod.rs` docs & `get_*` / `set_*` naming cleanup | `src/config/mod.rs`, `src/exporter/`, `src/capture.rs` | `f76197c` |
| [x] | **WP1a** | Stage 4i (rev): isolate legacy path into `src/compat/` (`--features softflowd_compat`) | `Cargo.toml`, `src/compat/`, `src/flow.rs`, `src/expire.rs` | `b563d91f3a8a021310201ed7e2d2382b72ae5358` |
| [x] | **WP1b1** | Make the preset Cache Layout behave as the fixed flow table | `src/cache/layout/` | `4df50251f245ed3797d8bbc46cbe74a7158b0cbb` |
| [x] | **WP1b2** | `u64` counters and expiry by watermark (`counterWatermark`) | `src/cache/layout/`, `yang/rsoftflowd.yang` | `85ba1a3be5d99f8c86fd720260f769b975878bef` |
| [x] | **WP1c1** | NetFlow v1 / v5 export on the Layout path | `src/exporter/` | `b4b2b24`, `e8c2dd7` |
| [x] | **WP1c2** | Comparison tests with the old path (Section 6.5, c1 to c8) | `tests/` || `6329c17` |
| [x] | **WP1d** | ntopng export on the Layout path | `src/exporter/` || `91e182d` |
| [x] | **WP1e1** | NetFlow v9 timestamp rejection test | `tests/cli_config.rs` || `a0e522e` |
| [x] | **WP1e2** | `flow_lookup` (`tree`/`hash-tree`/`hash`) | `src/cache/layout/`, `src/config/`, `yang/rsoftflowd.yang` || `f5b9b4d` |
| [x] | **WP1f1** | The binary always uses a `LayoutRun` | `src/bin/` || `1e8fe30` |
| [x] | **WP1f2** | Move the export and expiry of the fixed flow table to `src/compat/` | `src/compat/` || `420f74d` |
| [x] | **WP1f3** | Separate `FlowTrackParameters` from `FlowTracker` | `src/flow.rs`, `src/stats.rs`, `src/capture.rs` || `386f01a` |
| [x] | **WP2** | Separate directories per RFC 6728 UML (`export.rs`, `run.rs`, `observation_point`) | `src/cache/layout/`, `src/exporter/`, `src/cache/` | |
| [x] | **WP3** | Update IANA IE registry to `2026-12-01` | `src/ie/table.rs`, `scripts/gen_ie_table.py` | `18e005044f10bcef328848f6bdc1b818aa2953be` |
| [x] | **WP4a** | `ntopng` YANG extension (`extendedVersion`, `when`, `generated.rs`) | `yang/rsoftflowd.yang`, `src/config/generated.rs` | `a0606bea311e7e85a12dd7600b4e4d40ca790369` |
| [x] | **WP4b1** | `ipfixVersion` 1 / 5 in `--config`, with or without `cacheLayout` | `src/config/`, `src/exporter/` || `e8c2dd7` |
| [x] | **WP4b2** | `extendedVersion` (ntopng) in `--config` | `src/config/` || `a39f927`, `66bc23d` |
| [x] | **WP5** | Small `-R` fixes (log unknown IEs `MUST`, enlarge `SO_RCVBUF`) | `src/exporter/psamp.rs`, `src/capture.rs`, `src/netsock.rs` | `3703b2c` |
| [x] | **WP6a** | Fix non-compliance found by the RFC audits (RFC 5103 directional keys, §6.1.9 low bits in the PSAMP receiver) | `src/cache/layout/compile.rs`, `src/exporter/psamp.rs` || `7c55c94`, `c936264` |
| [x] | **WP6b** | `collector`: Biflow records without a directional key, low bits of IE 154 / 155 | `src/collector.rs` || `882b458` |
| [x] | **WP7** | Derive `preset.rs` defaults from YANG `default` (`*_or_default()`) | `yang/rsoftflowd.yang`, `src/cache/layout/preset.rs` || `4d1320c` |
| [x] | **WP8a** | Stage 5: 1 Cache → N ExportingProcesses (B6) | `src/config/`, `src/cache/run.rs`, `src/exporter/process.rs` | |
| [x] | **WP8b** | Stage 5: multiple Caches and SelectionProcesses (B1, B2, B4, B5, E8) | `src/config/`, `src/bin/rsoftflowd.rs`, `src/cache/run.rs`, `src/capture.rs` | |
| [x] | **WP9** | Stage 6: multiple ObservationPoints (B3, B7, C2) | `src/config/`, `src/observation_point/`, `src/bin/rsoftflowd.rs` | |
| [x] | **WP10a** | YANG `collectingProcess` (`udpCollector`) of `-R` and `receiveBufferSize` | `yang/rsoftflowd.yang`, `src/config/`, `src/netsock.rs` || `9abb020` |
| [ ] | **WP10** | Stage 7 & `collectingProcess`: `immediateCache` (PSAMP), `permanentCache`, Options, `--collector` YANG mapping (H1) | `yang/rsoftflowd.yang`, `src/cache/`, `src/collector/`, `src/exporter/` | |
| [ ] | **WP11** | Deferred: RFC 7011 transports (SCTP reconnect / PMTU / TLS & DTLS via `rtc-dtls` / PR-SCTP) | `Cargo.toml`, `src/exporter/`, `src/netsock.rs` | |
| [ ] | **WP12** | Future vision: IPFIX over QUIC (`draft-llg-opsawg-ipfix-over-quic`) | `yang/rsoftflowd.yang`, `src/exporter/`, `src/collector/` | |
| [ ] | **WP13** | Future vision: packet processing acceleration with XDP (`aya`) | `src/selector/`, `src/observation_point/` | |

Common rules for every WP:
- Start every file with `// SPDX-License-Identifier: BSD-2-Clause` and Copyright lines.
- Keep `#![forbid(unsafe_code)]`.
- Always run `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.
- Keep patches small and focused (one logical change per patch).

### 6.2 WP0: `src/config/mod.rs` Doc Refresh & `get_*` / `set_*` Naming Cleanup (High Priority)

- **Status**: `[x]` / **Commit**: `f76197c`
- **Task 1 (`src/config/mod.rs` L4–24)**: Replace obsolete references (`goflowd.yang`, "uses the Selection Process so far") with `rsoftflowd.yang`, `scripts/gen_config.sh`, and current pipeline support.
- **Task 2 (Rust API Guidelines C-GETTER)**:
  - Priority: (1) generation from YANG, (2) Rust API Guidelines, (3) keep softflowd names as far as possible. `get_interface_mac` is renamed although C uses that name; keep the original in the `Original:` section of its rustdoc.
  - `src/exporter/export_common.rs`: `get_pkts_until_template()` → `pkts_until_template()`
  - `src/exporter/mod.rs`: `get_active_now()` → `active_now()`
  - `src/capture.rs`: `get_interface_mac()` → `interface_mac()`
  - Audit `set_*` methods (`set_pkts_until_template`, `set_if_index`, `set_source_port`, `set_flow_lookup`, `set_datalink`) for consistency (setter `set_` prefixes are idiomatic in Rust, whereas `get_` on getters is not).

### 6.3 WP1a: Stage 4i (Revised) — Legacy Isolation in `src/compat/` (`--features softflowd_compat`)

- **Status**: `[x]` / **Commit**: `b563d91f3a8a021310201ed7e2d2382b72ae5358`
- Add `softflowd_compat = []` to `Cargo.toml` `[features]` (not in `default`).
- Move legacy fixed `Flow` / `FlowKey` / `expire.rs` / fixed-template export path into `src/compat/mod.rs` under `#[cfg(feature = "softflowd_compat")]`.
- Keep shared primitives (`ExpiryKey`, `ExpiryReason`, `ExpireMode`, `FLOW_END_REASON_*`, `FlowTrackParameters`, `TimeVal`, `NetflowTarget`, `v9_sequence`, `ipfix_idle_templates`) outside `compat`.
- Verify both `cargo test` and `cargo test --features softflowd_compat` pass with zero warnings.
- **Target files**: `Cargo.toml`, `src/lib.rs`, `src/compat/mod.rs` (new), `src/flow.rs`, `src/expire.rs`, `src/exporter/export.rs`, `src/exporter/export_common.rs`, `src/exporter/export_fixed.rs`, `src/exporter/export_template.rs`, `src/capture.rs`, `src/bin/rsoftflowd.rs`. In `src/bin/rsoftflowd.rs`, gate the legacy paths and their parity tests with the feature.
- **Done and remaining**: the fixed-Template NetFlow v9 / IPFIX exporter is now in `src/compat/` (the binary exports v9 / IPFIX from a Cache Layout, so it never reached it). The fixed flow table and its expiry stay in the default build, because NetFlow v1 / v5 (the default) and ntopng still use them. Moving them needs v1 / v5 / ntopng support in the Layout path first.
- **Remaining work**: WP1b–WP1f (Sections 6.4–6.8) isolate the fixed flow table.

### 6.4 WP1b1: Make the Preset Cache Layout Behave as the Fixed Flow Table

- **Status**: `[x]` / **Commit**: `4df50251f245ed3797d8bbc46cbe74a7158b0cbb`

#### Approach Common to WP1b–WP1f

- Every export format tracks flows with `LayoutFlowTable` and the preset Cache Layout. Only the encoder differs.
- The encoder of `LayoutRun` becomes an `enum` (`Template`: v9 / IPFIX, `Fixed`: v1 / v5, `Ntopng`). The `LayoutExportWorker` of `-M` takes the same `enum`.
- v1 / v5 / ntopng have no Template. One function turns a `LayoutFlow` into a fixed struct `FlowRecord` (addresses, ports, ToS, TCP flags, octets and packets of both sides, protocol, VLAN, MAC, start and last time), and both encoders use it.
- Besides `-v` of the command line, the format is selected by the YANG `ipfixVersion` (1 / 5 / 9 / 10) and by `ipfixVersion: 0` with `extendedVersion: "ntopng"` (WP4b). They may be combined with a `cacheLayout`: keys and aggregation follow the `cacheLayout`, and v1 / v5 / ntopng write those of their fixed items that the Layout has, and 0 for the others.
- New code goes in `src/exporter/fixed.rs` and `src/exporter/record.rs` (`FlowRecord`); `ntopng.rs` is changed to take a `FlowRecord`. This is done before WP2, directly in its destination (`src/exporter/`).
- softflowd is a past implementation; its undesirable behavior is not copied.

#### Changes

| Item | Decision | Today and change |
| --- | --- | --- |
| MPLS labels | Depth and values are part of the key (as the fixed flow table and C) | Not in the preset key. Add hidden keys to the preset only; `--config` follows the keys of its Layout |
| Large flows | WP1b2 changes this to expiry by watermark (Section 5.5) | As of WP1b1, expired only when the limit would be exceeded |
| `dump-flows` | The format of the fixed flow table (addresses, ports, TCP flags, flow label, VLAN, MAC) | The preset prints the key in hexadecimal. Use the same format with the preset |
| `-F hash` | Done (WP1e2) | ― |

#### Test Method

Common: unit tests build `ParsedPacket` in code and fix the clock (`param.adjust_time` and `last_packet_time`). The binary is checked by reading a pcap with `-r` and comparing the statistics of `-d` (`Flows expired`, `flows exported`).

| # | Target | Input | Expected |
| --- | --- | --- | --- |
| b1 | MPLS value | Two packets of one 5-tuple with labels 100 and 200 | 2 flows |
| b2 | MPLS depth | No label, one label, two labels | 3 flows |
| b3 | MPLS reverse | Both directions with the same label | 1 flow, one packet on each side |
| b4 | No effect on `--config` | b1 with a Layout that has no MPLS key | 1 flow |
| b5 | Over $2^{31}$ | Octets above $2^{31}$, then one packet | Not expired |
| b6 | Limit $2^{32}-1$ | A packet that reaches exactly $2^{32}-1$, then one more | The first stays in the flow; the second expires it and the new flow counts that packet only |
| b7 | `dump-flows` format | IPv4 both directions, IPv6 with a flow label, ICMP, `-T ether` | The same text as `render_dump_flows()` of the fixed flow table (except the seconds of `expires_in`) |

Run `cargo test`, `cargo test --features softflowd_compat` and `cargo clippy --all-targets -- -D warnings`.

- **Acceptance**: b1–b7 pass. The existing `--config` tests do not change.

#### WP1b2: `u64` Counters and Expiry by Watermark

- **Status**: `[x]` / **Commit**: `85ba1a3be5d99f8c86fd720260f769b975878bef`
- Done before WP1c. The checks are specified in Section 5.5.
- Add `leaf counterWatermark` (`uint8`, range 1 to 100, units percent, `default 99`) to the Cache in `yang/rsoftflowd.yang` and regenerate with `scripts/gen_config.sh`. The preset uses the same default through `*_or_default()`.
- Update the row of large flows in "Differences from the C version" of `README.md` / `README.ja.md`.
- **Test**: (g1) 4 octets: a flow exactly at the 99% watermark continues; above it, it is expired including that packet. (g2) With 50, exactly $2^{31}$ continues and $2^{31}+1$ expires. (g3) With 100, expired only when the limit would be exceeded. (g4) No overflow with lengths 1 and 8. (g5) 0 and 101 are errors at startup. Adjust b5 and b6 to this specification.
- **Acceptance**: g1–g5 pass.

### 6.5 WP1c: NetFlow v1 / v5 on the Layout Path

- **Status**: WP1c1 `[x]`, WP1c2 `[x]` / **Commit**: `b4b2b24`
- **Implementation (WP1c1)**: `maxPacketSize` and `--max-l4-payload-size` go to `FixedEncoder`; `maxPacketSize` wins, and 0 is the same as not given.
- **Counters**: for v1 / v5 the limit of the octet and packet counters is at most `u32::MAX`, and the watermarks come from the same limit (Section 5.5), so a flow expires before 32 bits overflow.
- **Items**: the items that the `cacheLayout` has (key or non-key) are exported; the others are 0.
- Share `export_build_flow_header()` for the header (`flow_sequence` of v5 is `flows_exported`, sampling is `0x4000 | rate`).
- IPv6 flows are not exported. One record for each direction that has packets. `nextHop`, AS and masks are 0.
- **Record limit**: use `maxPacketSize` of YANG `udpExporterParameters` (maximum IP packet size, RFC 6728). Because CLI `--max-l4-payload-size` specifies the L4 payload size, convert it to `maxPacketSize` by adding the IP header size (20 octets for IPv4, 40 for IPv6) and the UDP header size (8 octets) for compatibility. The standard 24 (v1) and 30 (v5) are the default when `maxPacketSize` is unset or 0 (30 v5 records are 1464 octets, above the IPFIX default payload of 1428, which does not apply to v1 / v5 by default). When `maxPacketSize` is too small for the standard record count, reduce the limit to `min(standard, floor((max_l4_payload - header) / 48))`, at least 1, where `max_l4_payload = maxPacketSize - (ip_header + udp_header)`. The NetFlow header is 16 octets for v1 and 24 for v5.
- Byte-for-byte equality with the old path is not required: a collector must get the same flow information.
- Count `records_sent`, `flows_exported`, `flows_dropped` and `packets_sent`; choose destinations for `-l` as `export_fixed.rs` does.

#### Test Method

An integration test with `--features softflowd_compat` feeds the same pcap (made in code) to the old and the new path. The datagrams are read with the decoder of `src/collector.rs`, normalized and compared.

- Compared: addresses, ports, protocol, ToS, TCP flags, octets, packets, start and end time, input and output interface.
- Not compared: how records are split into messages, their order, header time and sequence.
- Normalization: sort records by (addresses, ports, protocol, start time).

| # | Input / condition | Check |
| --- | --- | --- |
| c1 | TCP / UDP, both directions and one direction | The sets of records are equal |
| c2 | ICMP | type / code are in the destination port and equal |
| c3 | Each `-T` level, VLAN, MPLS, `-H` | Equal (with MPLS, the record counts too) |
| c4 | IPv4 and IPv6 mixed | IPv6 is not exported; IPv4 is equal |
| c5 | 70 flows | At most 24 (v1) or 30 (v5) per datagram; the totals are equal |
| c6 | `--max-l4-payload-size 512` (or equivalent `maxPacketSize`) | At most 10 per datagram for both ((512 - header) / 48); the totals are equal |
| c7 | `-s 10` (v5) | The sampling field is `0x400a` |
| c8 | Two exports | `flow_sequence` of the second is the number of flows exported before |

- **Implementation (WP1c2)**: `tests/layout_fixed_match.rs`. The 48-octet records are sorted and compared as they are, instead of being normalized through the decoder; they hold every compared item.
- **Known difference**: the fixed flow table keeps the ToS of the first packet only, so the record of the other direction has 0; the Layout path writes the ToS of that direction. A test pins this.
| c9 | `-l` with two destinations | Every record arrives once |

Manual check: run `rsoftflowd-collector` and `rsoftflowd -r sample.pcap -v 1` (and `-v 5`), and check the counts and values it shows.

- **Acceptance**: c1–c9 pass.

### 6.6 WP1d: ntopng on the Layout Path

- **Status**: `[x]` / **Commit**: `91e182d`
- Keep the TLV items and order of today's `add_tlv_flow()`. Both IPv4 and IPv6 are exported.
- VLAN and MAC are written only with `-T vlan` / `-T ether`.
- **Implementation**: `LayoutRun::ntopng()` uses a Layout with the fields of the IPFIX preset. Its counters have 4 octets and expire by the watermark of Section 5.5. The comparison test is `tests/layout_ntopng_match.rs`.
- **Known difference**: with `-T vlan` / `-T ether` the fixed flow table has the VLAN of each direction in its key, so the two directions are two flows. The Layout path makes one flow, and `DST_VLAN` (59) is 0.

#### Test Method

- d1: build the TLV payload from a `FlowRecord` and from a fixed-table `Flow` with the same contents, and compare byte for byte (IPv4, IPv6, VLAN, MAC, one direction).
- d2: open a ZMQ receiving socket in the test, process a pcap with `-v ntopng`, and check the number and contents of what arrives.
- Run `cargo test --features softflowd_compat`.
- **Acceptance**: d1 and d2 pass.

### 6.7 WP1e1 / WP1e2: NetFlow v9 Timestamp Rejection Test & `flow_lookup`

- **Status**: `[x]` / **Commit**: `a0e522e`, `f5b9b4d`
- Fix with a test that `--config` with `ipfixVersion: 9` and IE `150..=157` is an error at startup (Section 5.6).
- **`flow_lookup`**:
  - Add `flowLookup` (`tree`, `hash-tree` [default], `hash`) to `yang/rsoftflowd.yang` and regenerate with `scripts/gen_config.sh` (no `hash+tree` alias).
  - `tree` and `hash-tree` use Rust’s `HashMap`, which resolves hash collisions internally and never merges different keys, so nothing expires because of a collision.
  - `hash` reuses the slots of `src/flow.rs` (Section 5.7). Make the computation of the number of slots a function that both tables use, and give the Layout table a slot table. When the slot of a new key holds the flow of another key, that flow is expired (reason Collision, `flowEndReason` lack of resources).

#### Test Method

- e1: `ipfixVersion: 9` with each of IE 150–157 fails at startup; IE 21 / 22 succeed.
- e2: give the tests a way to use one slot and add two keys: `hash` expires the first; `tree` / `hash-tree` keep two flows.
- e3: two packets of one key (also in reverse) never expire it with `hash`.
- e4: all three modes can be set both by `--config` and by `-F`.
- **Acceptance**: e1–e4 pass.
### 6.8 WP1f: Switch Over and Isolate the Fixed Flow Table

- **Status**: WP1f1 `[x]`, WP1f2 `[x]`, WP1f3 `[x]` / **Commit**: `_______`
- **WP1f1**: `Option<LayoutRun>` is gone. PSAMP exports the packets themselves, so its table stays empty. `FlowTracker` remains for its parameters and statistics (WP1f3 separates them).
- **WP1f2**: `send_flows()` and the export, expiry, packet handling and export thread of the fixed table are in `src/compat/`, and their tests are built only with `softflowd_compat`. The old module paths are re-exported with that feature. `Flow`, `FlowTracker` and the statistics of the fixed table are left to WP1f3.
- **WP1f3**: the main program holds only `FlowTrackParameters` (with `flow_lookup` added). `FlowTracker` and the statistics of the fixed table are in `src/compat/`. `Flow` stays in `common.rs`, as export and format functions use it.
- Requires WP1b–WP1e.
- `rsoftflowd` always creates a `LayoutRun`; remove `Option<LayoutRun>` and its `None` branches.
- Separate `FlowTrackParameters` from `FlowTracker`, then move `FlowTracker`, the fixed-table parts of `expire.rs`, `export_fixed.rs` and `send_flows()` to `src/compat/`.
- Keep the comparison tests under `softflowd_compat`.

#### Test Method

- f1: run `cargo test` and `cargo test --features softflowd_compat`.
- f2: process a pcap with each of `-v 1 / 5 / 9 / 10 / psamp / ntopng`, before and after, and compare what a collector gets, normalized as in c. Record intended differences (the $2^{31}$ handling).
- f3: check the control socket (`statistics`, `dump-flows`, `delete-all`, `shutdown`) and `-M`.
- f4: with a large pcap, compare run time (median of three) and maximum resident memory (`/usr/bin/time -v`) before and after, and record them.
- **Acceptance**: f1 passes without warnings; f2 and f3 show no unintended difference.

### 6.9 WP2: Directory Separation per RFC 6728 UML

- **Status**: `[x]` / **Commit**: `_______`
- Move `src/cache/layout/export.rs` → `src/exporter/layout.rs`.
- Move `src/cache/layout/run.rs` → `src/cache/run.rs`.
- Extract pcap/offline input initialization from `src/capture.rs` into `src/observation_point/`.
- **Acceptance**: `src/cache/layout/` no longer depends directly on `crate::exporter`, and all tests pass.
- **Implementation**: `preset_encoder()` moved to `src/exporter/layout.rs` too. The opening of the input is in `src/observation_point/mod.rs` (`capture.rs` re-exports `setup_packet_capture()` and the related types).

### 6.10 WP3: Update IANA IE Registry to `2026-12-01`

- **Status**: `[x]` / **Commit**: `18e005044f10bcef328848f6bdc1b818aa2953be`
- Fetch `https://www.iana.org/assignments/ipfix/ipfix.xml` (`2026-12-01`), run `python3 scripts/gen_ie_table.py ipfix.xml`, inspect diffs against `2019-07-25`, and run `cargo test`.
- **Acceptance**: the `updated` date at the top of `src/ie/table.rs` is `2026-12-01`, and all tests pass.

### 6.11 WP4a: `ntopng` YANG Extension (`extendedVersion`)

- **Status**: `[x]` / **Commit**: `a0606bea311e7e85a12dd7600b4e4d40ca790369`
- **YANG 1.1 constraint (RFC 7950 §7.17)**: `grouping commonExporterParameters` cannot be targeted directly by `augment`. Define `grouping commonExporterExtension` and `augment` all three containers that `use` it (`udpExporter`, `tcpExporter`, `sctpExporter`).
- **Mutual exclusion with `ipfixVersion != 0`**:
  - **Option A (Recommended, preserves RFC 6728 schema paths)**: Augment `leaf extendedVersion` (`type string`, `default "ntopng"`) onto the 3 containers, enforce at runtime (and annotate with YANG `when "../ipfix:ipfixVersion = 0"`) that setting `extendedVersion` when `ipfixVersion != 0` is an error.
  - **Option B (YANG `choice`)**: Deviate standard `ipfixVersion` as `not-supported` and augment a `choice` switching between `ipfixVersion` and `extendedVersion` (changes standard JSON schema paths).
- **Runtime behavior (`src/config/apply.rs`)**: `ipfixVersion == Some(0)` and `extended_version_or_default() == "ntopng"` selects `0x7fff0001`; other `extendedVersion` values, `ipfixVersion != 0` with explicit `extendedVersion`, or mismatched values across destinations are rejected with errors.
- **Why `when`, not `must`**: `extendedVersion` has a `default`, so a `must` also applies to the default in use and rejects every configuration with `ipfixVersion` 10 (including the omitted one). With `when`, the default is not in use while the condition is false, and only an explicit value is an error.
- **`when` check in `pyang-rust` (to consider)**: `validate()` does not check `when` today, so the check in `apply.rs` above is needed. Consider adding to `pyang-rust` a `when` check limited to the form `../sibling-leaf = constant`, not the whole of XPath (an omitted sibling is evaluated with its `default`; unsupported expressions stay in the "not checked" list).
- **Acceptance**: `generated.rs` is generated without errors. Unit tests pass showing that `ipfixVersion: 0` with `extendedVersion` omitted or `"ntopng"` selects ntopng, and that `"unknown"`, or an explicit value with a non-zero `ipfixVersion`, is an error.
- **Scope of WP4a**: the YANG definition, `when` and the regenerated `generated.rs` (done). The check in `apply.rs` above and the connection to the export are WP4b.

#### WP4b: Select v1 / v5 / ntopng with `--config`

- **Status**: WP4b1 (1 / 5) `[x]`, WP4b2 (ntopng) `[x]` / **Commit**: `e8c2dd7`, `a39f927`, `66bc23d`
- Requires WP1c and WP1d.
- `ipfixVersion` 1 / 5 exports NetFlow v1 / v5; 0 with `extendedVersion` `"ntopng"` (also when omitted) exports ntopng. 9 / 10 are unchanged.
- An unknown `extendedVersion` with `ipfixVersion` 0, or different values among destinations, are errors at startup. The ntopng export is part of the normal build (there is no `ntopng` feature any more). It sends with the pure Rust `zeromq` crate (`src/exporter/zmq_pub.rs`: tokio on a thread of its own, connecting again after a disconnect, and waiting 300 ms at the end). The receiving side of the tests is a ZMTP 3.0 SUB written with the standard library only (`tests/common/zmtp.rs`); libzmq is not used.
- Remove the refusal of `extendedVersion` in `unsupported.rs`.
- **Test**: with `--config`, set 1 / 5 / 0, with and without `cacheLayout`, and check what the collector (the ZMQ receiver for ntopng) gets. Test each error above.

### 6.12 WP5: Small `-R` Improvements (Log Unknown IEs & Enlarge `SO_RCVBUF`)

- **Status**: `[x]` / **Commit**: `3703b2c`
- Log unknown/unused IEs received in `-R` Data Records (RFC 7011 §9, `MUST`, ×), avoiding log flooding.
- Increase `-R` UDP socket `SO_RCVBUF` (e.g., 4 MiB matching `collector`) and verify 120-message burst ingestion without drops.

### 6.13 WP6: Fix Non-compliance Found by the RFC Audits

- **Status**: WP6a (`compile.rs`, `psamp.rs`) `[x]`, WP6b (`collector.rs`) `[x]` / **Commit**: `7c55c94`, `c936264`, `882b458`
- `compile.rs`: make it an error when a Layout has Reverse IEs and no directional key (`pairs.rs`).
- `psamp.rs`: clear the bottom 11 Fraction bits (`0x7ff`) of `observationTimeMicroseconds` before conversion (nanoseconds unchanged).
- `collector.rs`: drop and log Biflow records without a directional key; mask the low bits of IE 154 / 155 (RFC conformance is preferred over identical output with C / C++).
- **Acceptance**: unit tests for each pass, and the existing `unidirectional` / `bidirectional` tests still pass.

### 6.14 WP7: Migrate `preset.rs` Defaults to YANG `default`

- **Status**: `[x]` / **Commit**: `4d1320c`
- Replace hardcoded literals in `src/cache/layout/preset.rs` with `*_or_default()` calls on `generated.rs` types, adding any missing defaults to `yang/rsoftflowd.yang`.
- **Acceptance**: the defaults in `preset.rs` come from `*_or_default()` of `generated.rs`, and the preset output is byte-for-byte the same as before.
- **Implementation**: the values of `Settings` come from `*_or_default()`; nothing was added to `yang/rsoftflowd.yang`. `zero_missing_keys` (as the fixed flow table) and the field lengths are values of the preset, not leaves of the model, and stay in the code.

### 6.15 WP8: Stage 5 — Multiple Caches & ExportingProcesses (B4–B7, E8)

#### WP8a: 1 Cache → N ExportingProcesses (B6)

- **Status**: `[x]` / **Commit**: `_______`
- Every ExportingProcess gets the same records, in the order of the `exportingProcess` references of the Cache. Version (1 / 5 / 9 / 10 / ntopng), protocol, `sourceIPAddress`, `exportMode`, Template refresh and `maxPacketSize` can differ between ExportingProcesses. The destinations of one ExportingProcess still have to agree, as before.
- More than one needs a `cacheLayout` (the preset Layout without `--config` depends on the version).
- `Flows exported`, packets, records and send failures in the statistics are the sums over all ExportingProcesses. Expired flows are counted once.
- With at least one NetFlow v1 / v5 ExportingProcess, the counters of the Cache expire at the watermark of 4 octets, which affects the other versions too.

#### WP8b: Multiple Caches (B1, B2, B4, B5, E8)

- **Status**: `[x]` / **Commit**: `_______`
- Each SelectionProcess that the ObservationPoint refers to gets every packet on its own (they are not chained).
- Each Cache has its flow table, expiry, counters and ExportingProcesses. `-s`, `Packets processed` and `Packets not selected` are per Cache.
- A packet that several SelectionProcesses of one Cache select is counted once for each (warned at startup).
- An ExportingProcess referred to by several Caches has a Transport Session for each (its own socket, sequence numbers and Templates).
- With two or more Caches each needs a `cacheLayout` (so `-M` and `-v psamp` cannot be used).
- Options apply to all Caches unless the configuration overrides them. A batch of packets is at most the smallest `maxFlows`.
- Separation by `observationDomainId` (B7) cannot arise with one ObservationPoint and is left to WP9.

### 6.16 WP9: Stage 6 — Multiple ObservationPoints (B3, B7, C2)

- **Status**: `[x]` / **Commit**: `_______`
- Each ObservationPoint has its own Selector instances, so states and counters are separate (B3). Several `ifName` of one ObservationPoint share one Selection Sequence.
- There is a flow table per (Cache, `observationDomainId`) (B7); without `observationDomainId` it is 0. ObservationPoints of the same Domain share the table.
  - Each Domain has its own Transport Session of the ExportingProcesses (socket, sequence numbers, Templates).
  - `maxFlows` applies to each Domain, not to the Cache as a whole.
  - `-M` and `-v psamp` cannot be used with two or more Domains.
- With two or more inputs every ObservationPoint needs `ifName` or `offlineFile`, and the two cannot be mixed. Several `offlineFile` must be regular files and are read in the order of the packet times (C2).
- `ingressInterface` / `egressInterface` (both the number of the receiving interface) as a flow key of the `cacheLayout` give each interface its own flows; as non-key fields they export that of the first packet (as `match` / `collect` of Flexible NetFlow). As a key in a `bidirectional` Cache, the reverse direction received on another interface is another flow. With two or more `offlineFile` the number is 0.
- The interface number and name of the Options Data are 0 / empty unless one interface feeds the flow table.
- The `ifName` of one ObservationPoint need the same data link type. The MAC address of `-H` is detected only with one input.

### 6.17 WP10: Stage 7 & `collectingProcess` Mapping (E1, E4, G5, G9–G12, H1)

- **Status**: `[ ]` / **Commit**: `_______`
- **WP10a `[x]`** (`9abb020`): a `collectingProcess` with one `udpCollector` is the input of `-R` (`localPort`, 4739 by default, and the added leaf `receiveBufferSize`, 4 MiB by default). It cannot be used with `ifName` / `offlineFile` of the `observationPoint`. The rest (`--collector`, addresses, Template management) stays in WP10.
- **WP10b `[x]`**: `immediateCache`: one record per packet, exported at the next scan. It needs a `cacheLayout`, which cannot have `isFlowKey` or Reverse IEs; `maxFlows` and `-t` are not used.
- **WP10b2 `[x]`**: the rest of the PSAMP Packet Report (RFC 5476): packet sections, `digestOutput` of `filterHash`, `selectionSequenceId` and Report Interpretation, then the replacement of `-v psamp`.
- **WP10c `[x]`**: `permanentCache`. Every `exportInterval` (60 s by default) the flows with packets since their last record are exported and their delta counters start at 0 again. `flowStart*` stays that of the flow, `flowEndReason` is 2 (active timeout). It needs a `cacheLayout`, and `flowLookup: hash` does not expire on a slot collision. A flow whose counter is full is reported at once and stays. At the end and with `expire-all` all flows are exported and removed.
- **Remaining ExportingProcess items**: `optionsTemplate*` and the other `optionsType`s (G12), the Selector statistics in the statistics text (D5). `fallback`, `sendBufferSize`, `maxPacketSize` and `rateLimit` are done.
- Remove `deviation "/ipfix:ipfix/ipfix:collectingProcess"` and map `--collector` and `-R` configuration to YANG `collectingProcess` (H1).

#### Design proposal of `collectingProcess` (WP10, H1)

`--collector` is the mode that prints what it receives; `-R` makes the received packets the input of the metering.

| Step | Content | Status |
|---|---|---|
| H1-1 | `rsoftflowd --collector --config FILE` (and `rsoftflowd_collector`) reads `localPort`, `localIPAddress` and `receiveBufferSize` of the `udpCollector`s (several). The `udpCollector` of `-R` gets `localIPAddress` (one) | Todo |
| H1-2 | `templateLifeTime`, `optionsTemplateLifeTime` (default 1800 s), `templateLifePacket`, `optionsTemplateLifePacket`, for `--collector` and `-R` | Todo |
| H1-3 | `tcpCollector` (Templates per connection, Template Withdrawals are handled) | Todo |

- The configuration file of `--collector` has `collectingProcess` only; `observationPoint` and the like are errors. It overrides `-p` / `-b` with a warning; `-t` and `--log-sequence-gaps` are given on the command line.
- Without `localIPAddress` it listens on all addresses (IPv4 and IPv6). The default of `--collector` on the command line (127.0.0.1) does not change.
- A `collectingProcess` of `--config` without `--collector` is the input of `-R` as before.
- Not covered: `sctpCollector` and `transportLayerSecurity` (WP11), `fileReader`, the `exportingProcess` of a `collectingProcess` (relay).

#### The rest of the PSAMP Packet Report (WP10b2)

The requirements of RFC 5476 and the steps. They build on `immediateCache` (WP10b).

| Step | Item | RFC 5476 | Status |
|---|---|---|---|
| 10b2-1 | Packet content: `dataLinkFrameSection` (315), `ipHeaderPacketSection` (313), `ipPayloadPacketSection` (314), `dataLinkFrameSize` (312) | 6.4.1 MUST | Done |
| 10b2-2 | `selectionSequenceId` (301), `digestHashValue` (326, `digestOutput` of `filterHash`) | 6.4.1 MUST | Done |
| 10b2-3 | Report Interpretation: Selection Sequence, Selector, Selection Sequence Statistics (periodic), Accuracy | 6.5 (the first three MUST, Accuracy SHOULD in 6.5.4) | Done |
| 10b2-4 | `mplsLabelStackSection` (316), `mplsPayloadPacketSection` (317) | Choices of 6.4.1 | Done |

The export rate limit (6.3 MUST) is done by `rateLimit` (WP10d).

Design:

- **Sections**: only in the `cacheLayout` of an `immediateCache`. Always variable-length (RFC 7011 section 7), never padded (6.4.1 MUST NOT). `ieLength` is the maximum number of octets: 64 if absent, 1 to 9216 (jumbo frames). The whole payload is not exported by default (section 7).
  - On a live input without `-C` / `snapLength` the capture length is what the sections need (at least 256); a shorter one given is warned.
  - What does not fit in a message (1428 by default, `--max-l4-payload-size` / `maxPacketSize`) is cut, and the record is not dropped; `dataLinkFrameSize` tells the original length. A whole Ethernet frame (1518) needs a limit of about 1600. Over UDP a message larger than the path MTU is fragmented (RFC 7011 section 10.3.3 advises against it), so use TCP or jumbo frames.
  - `dataLinkFrameSection` starts at the link layer; an error for an input that is not Ethernet.
  - `ipHeaderPacketSection` starts at the IP header, `ipPayloadPacketSection` after the IPv4 header (with options) or the fixed IPv6 header. Length 0 for a packet that is not IP, and for PPP / PFLOG inputs.
  - `mplsLabelStackSection` starts at the top of the MPLS label stack (with enough `ieLength` it has octets of the payload too, as the IANA definition says), `mplsPayloadPacketSection` after the bottom label. They end where the IP packet under the labels ends, or with the frame when it is not IP (a pseudowire). The length is 0 without labels and for inputs other than Ethernet / Linux cooked; a stack cut before its bottom has no payload. `sectionOffset` is not supported (always 0).
  - A `cacheLayout` with a variable-length field needs other fields of 3 octets or more (padding of RFC 7011 section 3.3.1). NetFlow v1 / v5 / ntopng do not export them.
  - `dataLinkFrameSize` is the length of the received frame.
- **`selectionSequenceId`**: numbered from 1 for each (ObservationPoint, SelectionProcess) in the order of the configuration. Exported only if the `cacheLayout` has it. A Packet Report without it does not meet PSAMP, which is warned at startup (it is not added, so that the Template is not changed implicitly).
- **`digestHashValue`**: the values of the `filterHash` Selectors with `digestOutput`, in the order of the Selectors, go into the `digestHashValue` fields in the order of the `cacheLayout`. It is a configuration error if a SelectionProcess of the Cache does not have as many digests as the Layout has fields (6.4.1 MUST), or feeds a Cache other than an `immediateCache`.
- **Report Interpretation** (10b2-3): the next section.
- **`-v psamp`**: kept as it is for the compatibility with the C version (not replaced).

#### Report Interpretation (10b2-3, RFC 5476 section 6.5)

- **For**: the IPFIX Exporting Processes of an `immediateCache` with `selectionSequenceId`. Nothing with NetFlow v9 / v5 / v1 / ntopng.
- **Options Template IDs**: from 257 (256 is the present option record of softflowd, data start at 512).
- **Sending**: without any `options` setting. The `optionsType`s `selectionSequence`, `selectionStatistics` and `accuracy` are supported, the others are errors.
  - The Selection Sequence and Selector Reports go with the Templates (before the first Packet Report and at the refresh). With an `optionsTimeout` (milliseconds, default 0) other than 0 they are also sent at that interval.
  - The Statistics are sent at the `optionsTimeout` interval (default 30000, the value of the examples of RFC 6728) and at the end, also when no packet is selected. The periodic export is a MUST (section 6.5.3), so 0 is an error (the "on change" of RFC 6728 is not supported).
- **Observation Point**: `observationPointId` (138), from 1 in the order of the `observationPoint`s. `ingressInterface` is 0 for all of several `offlineFile`s.
- **`selectorId`**: from 1 in the order of the (selectionProcess, selector) of the configuration. The same ID at all Observation Points; the statistics are those of each Selection Sequence.
- **Selectors**: `selectorAlgorithm` is 1 count-based, 2 time-based, 3 n-out-of-N, 4 uniform, 5 `filterMatch`, 6 BOB.
  - No value stands for `selectAll`: it is reported as count-based with `samplingPacketInterval` 1 and `samplingPacketSpace` 0.
  - `filterMatch` is reported with the IE of the configuration and its value in the type of that IE.
  - The selected ranges of `filterHash` are limited to 32 bits and overlapping and adjacent ones are merged (16 at most after that). `hashInitialiserValue` is not sent (optional; section 6.2 on security).
- **Statistics**: `selectorIdTotalPktsObserved` (318), then `selectorIdTotalPktsSelected` (319) in the order of the Selectors. Names as in errata 3826 / 3827.
- **Accuracy**: only when `accuracy` is configured (the opening of section 6.5 says MUST, section 6.5.4 SHOULD). For each `observationTime*` of the `cacheLayout`, `informationElementId` as the scope and `absoluteError` in the unit of the IE (seconds 1, milliseconds 1, microseconds 2, nanoseconds 1000). It is the resolution of the capture time (microseconds) and of the encoding, not the accuracy of the clock.
- **Not done**: a destination that `fallback` adds may not get the Report Interpretation until the next Template refresh.

#### `exportMode` `fallback` (G5) and the differences from RFC 6728

`fallback` of RFC 6728 / `ietf-ipfix-psamp.yang` sends each Data Record to one destination, and uses the secondary, then the tertiary one on failure. It defines neither a failure nor a return to the primary one.

- **TCP / SCTP**: one destination at a time (as the RFC). A send error moves to the next one, without return and without reconnection. A destination that cannot be connected at startup is left out.
- **UDP (differs from RFC 6728)**: the failed destination is still sent to and the next one is **added** (the same for the third and later). A record goes to several destinations, so that Collectors may have duplicates.
  - Failures are `send()` errors and the ICMP errors of the socket error queue (`IP_RECVERR`). Silent drops are not noticed (RFC 7011 section 10.3.5). The error queue is Linux only.
  - There is no fixed timer. A message is a success when no error arrives within a window after it; two in a row bring the destination back and the added ones are left out. The window is the larger of the round trip (arrival of the ICMP error minus the sending time) and the smaller of the last two times between errors (for the ICMP rate limit of hosts).
  - In the first errors of an outage the window is short, so that the destination may be brought back wrongly (the next error adds again).
- **Templates**: with any transport, a destination that starts to be used gets the Template Sets first; so does a UDP destination that works again. Options Data Records are not sent again.
- Each destination has its own IPFIX Sequence Numbers. The NetFlow v9 Sequence Number is shared.
- Not to be used with `rateLimit` or `ntopng` (configuration error).

### 6.18 WP11: Deferred — RFC 7011 Transport Extensions

- **Status**: `[ ]` / **Commit**: `_______`
- SCTP reconnection (10.2.4), PMTU discovery (10.3.3), TLS 1.2+ / DTLS 1.2+ (11.1; evaluate `rtc-dtls` per Section 4.5 including `unsafe` audit and `rust-version = "1.89"` bump), and PR-SCTP (10.1).

### 6.19 WP12: Future Vision — IPFIX over QUIC (`draft-llg-opsawg-ipfix-over-quic`)

- **Status**: `[ ]` / **Commit**: `_______`
- Reference: `draft-llg-opsawg-ipfix-over-quic-04` (IPFIXoQUIC, 2026-10-26).
- Design points: Exporter = QUIC client, Collector = QUIC server, ALPN `"IPFIXoQ"` (`0x49 0x50 0x46 0x49 0x58 0x6f 0x51`), client-initiated unidirectional streams (`0x2`), binding each `(Transport Session, Observation Domain ID, Template ID)` to a single stream without cross-stream rebinding, per-`(Transport Session, Stream ID, Observation Domain ID)` Sequence Numbers, mandatory TLS 1.3+ client-certificate mutual authentication, **strict prohibition of 0-RTT Early Data (`MUST NOT`)**, no Template ID reuse after `RESET_STREAM`, minimum 60s default reconnect interval, no anycast targets, and future `yang/rsoftflowd.yang` augmentation for QUIC parameters.

### 6.20 WP13: Future Vision & Acceleration: XDP (`aya`)

- **Status**: `[ ]` / **Commit**: `_______`
- **Details**:
- To prepare for future in-kernel packet processing acceleration via XDP (`aya`), maintain the design principle of extracting `filterMatch` IEs directly without complex BPF filter compilation (`matches_direct`).
- Current reliance on `parse_packet` is fully acceptable and need not be rigidly constrained by BPF bytecode limitations.

## 7. Open Audits & Pre-Implementation Checks

- Run PSAMP suites in `tools/softflowd_test*.py` and `test_d47_*`.
- Run `cargo-geiger` / `unsafe` audit on `rtc-dtls` and evaluate pure-Rust `RTCCryptoProvider` options prior to WP11.
