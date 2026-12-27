# RFC 7011 Requirements and softflowd Implementation Comparison

Created: 2026-12-22, updated: 2026-12-27

## Prerequisites

Targets are C version (origin `9f6cb35`), C++ version (`cafedbc`), and Rust version (origin `e99b5e3`).

The basis is the text of [RFC 7011](https://www.rfc-editor.org/rfc/rfc7011.txt) and verification of the corresponding source code sections. This is not an audit of every line of code. On 2026-12-25, the keywords of Chapter 3 to Section 10.1 were checked again against the text; Section 10.2 onwards and Chapter 11 were not.

Judgment: ○ Compliant / △ Partial / × Non-compliant / ― Not applicable / ? Unverified. Lines without implementation names are common judgments across all three implementations, but the scope of source code verification for C++ is narrower than for C and Rust.

## Criteria

"Strength" is the [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) keyword used by the text of RFC 7011.

| Strength | Meaning | If not satisfied (violation) | Policy |
| --- | --- | --- | --- |
| MUST | Required for conformance | Non-compliant | Implement. A requirement to be able to configure something is met by an option |
| MUST NOT | Prohibited | Non-compliant: the prohibited thing is actually sent or done | Fix, with the highest priority (Proposal) |
| SHOULD, SHOULD NOT | May be deviated from for a valid reason, after weighing the consequences | A difference from the recommendation, not non-compliance by itself | Keep the default behavior and make it selectable (Decided) |
| MAY | Optional | No violation | Implement as needed |
| Definition, Description | Format or behavior stated without a keyword | Breaking a format breaks interoperability | Follow the format |

"Judgment" means the following.

| Judgment | MUST, MUST NOT | SHOULD, SHOULD NOT |
| --- | --- | --- |
| ○ | Satisfied (or configurable, where that is what is required) | Satisfied by default |
| △ | Not satisfied by some implementation, path or condition | Satisfiable with an option, or not satisfied in part |
| × | Not satisfied (non-compliant) | No way to satisfy it |
| ― | Not applicable, or a MAY that is not implemented | Same |
| ? | Unverified | Unverified |

## Correspondence Status (2026-12-25)

| Item (Section) | C | C++ | Rust |
| --- | --- | --- | --- |
| Sequence number and v9 count (3.1, RFC 3954) | Imported | Imported | Imported |
| Count sequence numbers per destination for `-l` (3.1) | Imported | Imported | Imported |
| Send `-l` PSAMP Template to all destinations (8) | N/A | N/A | Imported |
| UTF-8 for interfaceName (6.1.6) | Imported | Imported | Imported |
| Receive 65535 octets (10) | Imported | N/A | Imported |
| Discard malformed PSAMP (9.1) | Imported | Imported | Imported |

All items in the table above have been imported. Other non-compliances remain.

## Summary

| Priority | Non-compliance | Strength | Size of work (guess) |
| --- | --- | --- | --- |
| Done | Cannot configure Template resend interval in C and C++ (8.4) | MUST | Small |
| Done | Truncation of interfaceName can result in invalid UTF-8 (6.1.6) | MUST NOT | Small |
| Done | `-R` receive buffer less than 65535 (10) | MUST | Small |
| Done | `-R` does not interpret Templates and assumes fixed format (8, 9) | MUST | Medium |
| 5 | No TLS and DTLS (11.1) | MUST | Large. Need to decide whether to support |

Aside from RFC, the problem that Rust's `-A nano` output elements 154/155 (microseconds) has been fixed (`ca6edf7`).

## Language-Specific Correspondence Policy

Make rsoftflowd (Rust) a superset of softflowd (C). Items that can be resolved by adjusting parameters are implemented in both C and Rust, and time-consuming features are put into Rust only if implementable.

Categories: "Decided" for requested items, "Proposal" for items tentatively assigned according to this policy. C++ follows C (Decided).

| Order | Item (Section) | C | Rust | Category |
| --- | --- | --- | --- | --- |
| 1 | Cut interfaceName at character boundaries (6.1.6) | Implemented | Implemented (`2f80d5a`) | Decided |
| 1 | Output IE 156/157 with `-A nano` (non-RFC) | Supported | Fixed (`ca6edf7`) | Decided |
| 1 | Set receive buffer to 65535 (10) | Implemented | Implemented (`90010ea`) | Decided |
| 1 | Zero out the lower 11 bits of microsecond fractional part (6.1.9) | Implemented (`c-0006`) | Implemented (`8aa099e`) | Decided |
| 1 | Inspect received Length (9.1) | Implemented | Implemented (`0c2abc4`) | Decided |
| 1 | Continue processing remaining destinations even if sending fails for one (10.2.2) | Done (`c-0007`, `c-0008`) | Done | Decided |
| 2 | Specify Template resend interval (8.4) | Done | Done | Decided |
| 2 | Lower limit of maximum payload length to 512 (10.3.3) | Done | Done | Decided |
| 2 | Send Template multiple times before Data (8.4), with a configurable count that defaults to 1 | Done | Done | Decided |
| 2 | Resend Template even when there is no data to send (8.4) | Done | Done | Decided |
| 2 | Use 4739 when port is omitted (10.1), for all versions | Done | Done | Decided |
| 2 | Record sequence number gaps on reception (9), selectable in the collector and disabled by default | Done | Done | Decided |
| 3 | Interpret Templates with `-R` (8, 9) | Done | Done | Decided |
| 3 | SCTP reconnection (10.2.4) | Not supported | To do | Proposal |
| 3 | PMTU discovery (10.3.3) | Not supported | To do | Proposal |
| 4 | TLS, DTLS (11.1) | Not supported | To do | Decided |
| 4 | PR-SCTP (10.1) | Not supported | To do | Decided |

Export Time (3.1) for `-a` is proposed not to be changed as it is the intended behavior of the option. Rust-only features will ensure output matches C byte-for-byte unless specified otherwise (Proposal).

### Notes When Setting to 512 Octets

The first message of the C version combined headers, Templates, and Options, totaling 420 without options, 484 with `-b`, and 644 with `-x 10 -b`. Since there are combinations exceeding 512, lowering the lower limit requires processing to split Templates across multiple messages. Parameter changes alone are not enough.

Decided: Templates that do not fit will be split into multiple messages. The default remains 1428, and a warning is issued when a size over 512 is given for IPFIX over UDP.

### Implementation Prospects for Rust-Only Features

| Feature | Prospect | Unverified Points |
| --- | --- | --- |
| TLS | Expected to be implemented with `rustls` | Maturity of a pure Rust cryptography provider |
| DTLS | Use a Rust implementation and avoid depending on OpenSSL (`rustls` has no DTLS) | Maintenance, license and MSRV of the candidates |
| PR-SCTP | Needs investigation | Means to specify while maintaining `forbid(unsafe_code)` in `lib.rs` |

TLS 1.0, 1.1 and DTLS 1.0 are deprecated by [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996). Proposal to implement with TLS 1.2+ and DTLS 1.2+ rather than specifying the RFC 7011 version.

## Chapter 3 Message Format

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 3.1 | Version is 10, Length is total message length | Definition | ○ | |
| 3.1 | Export Time is the time the header leaves the Exporter | Definition | △ | Uses the time of the last packet for `-a` |
| 3.1 | Sequence number is cumulative Data Records sent. Options counted, Templates not counted | Definition | ○ | After patch application. Per destination for `-l` |
| 3.1 | ID is 0 if no specific Observation Domain | SHOULD | ○ | Default is 0 |
| 3.2 | Enterprise Number attached if Enterprise bit is 1 | MUST | ○ | Used for reverse IEs |
| 3.3.1 | Do not mix different record types in one Set | MUST NOT | ○ | |
| 3.3.1 | Padding is 0 and shorter than shortest record | MUST | ○ | C initializes send buffer to 0 each time. C++ and Rust unverified (?) |
| 3.3.2 | Set ID is 2, 3, 256 or greater | Definition | ○ | |
| 3.4.1 | Template ID is unique and 256 or greater | Definition | ○ | 256, 1024, 1025, 2048, 2049, 3072, Layout starts from 512 |
| 3.4.2 | Scope Field Count must not be 0 | MUST NOT | ○ | 1 for meteringProcessId |

## Chapter 4 Specific Reports

Options Templates for 4.1-4.4 (measurement stats, reliability stats, Flow Keys) are MAY and are not implemented (―). softflowd outputs its own custom Options Template.

## Chapter 5 Time

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 5.1 | Export Time is 32-bit UNIX seconds | Definition | ○ | Treatment of `-a` is as in 3.1 |
| 5.2 | Output modulo $2^{32}$ | SHOULD | ○ | Truncate to 32 bits |

## Chapter 6 Encoding of Information Elements

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 6.1.1, 6.1.2 | Integers and addresses in network byte order | MUST | ○ | All IE values not checked |
| 6.1.6 | Do not send invalid UTF-8 strings | MUST NOT | ○ | Cut at character boundaries |
| 6.1.9 | Microsecond time in NTP format | Definition | ○ | |
| 6.1.9 | Lower 11 bits of fractional part should be 0 | SHOULD | ○ | |
| 6.2 | Do not use reduced-size encoding for time types, etc. | MUST NOT | ○ | Length of output IEs 150-157 is as specified |

## Chapter 7 Variable-Length Information Elements

Variable-length information elements are not used, so not applicable (―).

## Chapter 8 Template Management

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 8 | Send Template before Data | SHOULD | ○ | Template comes first in the same message |
| 8 | Send Options Template and related Templates in the same message | SHOULD | △ | Sent in separate messages when a small size splits the Templates |
| 8.2 | Data Export Time must not precede Template | MUST NOT | ○ | |
| 8.3 | Send SCTP Templates reliably with ordered delivery | MUST | ○ | Normal stream transmission |
| 8.4 | Periodically resend Templates in UDP | MUST | ○ | Every 16 messages and every 600 seconds by default; also without data on a live capture |
| 8.4 | Can configure resend interval | MUST | ○ | `--template-refresh-packets` and `--template-refresh-seconds` |
| 8.4 | Send Template multiple times before Data | SHOULD | △ | Once by default. Configurable with `--template-initial-count` (UDP) |
| 8.4 | Do not send Template Withdrawal in UDP | MUST NOT | ○ | |

## Receiving Side Audit (collector and `-R`)

On 2026-12-26, Chapters 8 to 10 of RFC 7011 were checked against the text. Chapter 11 was not.

"collector" means the `softflowd_collector` family of the three languages (including `--collector`), and "-R" the PSAMP reception. A row checked by "Run" had crafted messages sent to the three collectors, with the same result. The `-R` column includes what was checked on 2026-12-27 by running `-R` of the three languages. A row checked by "Code" is a judgment from reading the C code.

| Section | Requirement | Strength | collector | -R | Checked | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 8 | Keep received Templates and decode with them | MUST | ○ | ○ | Run | `-R` drops Data received before its Template |
| 8 | Do not use Templates of another Transport Session | MUST NOT | ○ | ○ | Run | IPFIX is keyed by address and source port; v9 by address and Source ID as in RFC 3954 |
| 8 | Separate Templates by Observation Domain | MUST | ○ | ○ | Run | |
| 8 | Do not assume Template and Data are in the same message | MUST NOT | ○ | ○ | Run | |
| 8 | Properly handle Templates with repeated IEs | MUST | △ | △ | Code | The later value overwrites |
| 8.4 | Ignore Template Withdrawals over UDP | MUST | ○ | ○ | Run | |
| 8.4 | Replace a different Template with the same ID | MUST | ○ | ○ | Code | |
| 8.4 | Template lifetime | MAY | ― | ― | Code | |
| 9 | Listen for Exporters | MUST | ○ | ○ | Run | UDP only |
| 9 | Note IEs that are not understood | MUST | ○ | × | Run | The collector prints them in the `x` column and keeps enterprise IEs apart from IANA ones (the reverse direction of `-b` is `rpkt`, `rbyt` and so on). `-R` does not note the IEs it does not use |
| 9 | Accept padding | MUST | ○ | ○ | Run | |
| 9, 10.3.2 | Log out-of-sequence messages | SHOULD | △ | ○ | Run | `--log-sequence-gaps` in the collector (disabled by default). `-R` always logs them |
| 9.1 | Discard malformed messages | MUST | ○ | ○ | Run | A message whose lengths do not agree is dropped as a whole |
| 9.1 | Log malformed messages | SHOULD | ○ | ○ | Run | The collector writes to standard error, `-R` to the log |
| 9.3 | Accept Data without its Template | SHOULD | ○ | ○ | Code | The Set is dropped |
| 3.4.2.1 | Support the listed scope IEs | SHOULD | △ | ― | Code | Only `systemInitTimeMilliseconds` is used. `-R` does not use Options Data |
| 5.2 | Interpret timestamp wraparound with the current date | SHOULD | × | × | Code | Values are used as they are |
| 10 | Handle up to 65535 octets | MUST | ○ | ○ | Code | |
| 10.1 | Implement SCTP with PR-SCTP | MUST | × | × | Code | UDP only |
| 10.1 | Listen on port 4739 by default | Description | ○ | ― | Run | `-R` requires a port |
| 10.1 | Port can be changed | MUST | ○ | ○ | Run | |

## Chapter 10 Transport

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 10 | Receiver handles up to 65535 octets | MUST | ○ | Supported: C and Rust 65535, C++ 65536 |
| 10.1 | Implement SCTP using PR-SCTP | MUST | △ | SCTP can be used, but partial reliability is not specified. Interpretation check needed |
| 10.1 | Connect to port 4739 or 4740 by default | Description | ○ | 4739 when `-n` has no port |
| 10.1 | Can change port | MUST | ○ | |
| 10.2.2 | Account discarded records in sequence numbers | MUST | △ | Send failures are ignored and processing continues (except `-l`). Failed records are counted as dropped |
| 10.2.4 | Attempt reconnection after SCTP disconnection | SHOULD | × | Connects only at startup (C, Rust) |
| 10.3.2 | Attach UDP checksum | MUST | ○ | OS default behavior (unverified) |
| 10.3.3 | Configure not to exceed PMTU | MUST | △ | Size can be specified, but PMTU is not checked |
| 10.3.3 | Max 512 octets if PMTU unknown | SHOULD | △ | Default is 1428. Sizes down to 512 can be specified; templates that do not fit are sent in several messages |
| 10.4.1 | Count discarded records in TCP | MUST | △ | Unsent records are added to the drop count per destination. Not reported to Collector. PSAMP not counted |

## Chapters 11 and 12 Security and Management

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 11.1 | Support TLS 1.1 for TCP, DTLS 1.0 for UDP and SCTP | MUST | × | No encryption feature |
| 11.2–11.8 | Authentication, attack mitigation, privacy, etc. | — | ? | Text not checked |
| 12 | Management considerations | — | ? | Text not checked |

## Not Included in This Table

PSAMP (RFC 5475–5477), Biflow (RFC 5103), Information Element definitions (IANA), and NetFlow v9 (RFC 3954) overall have not been checked.
