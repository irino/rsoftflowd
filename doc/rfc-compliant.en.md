# RFC 7011 Requirements and softflowd Implementation Comparison

Created: 2026-12-22

## Prerequisites

Targets are C version (origin `7e2b3be`), C++ version (`56b398b`), and Rust version (origin `448a216`). Unapplied patches as of 2026-12-23 are: `c-0006` through `c-0010`, `cpp-0005` through `0007`, `0071` through `0075`.

The basis is the text of [RFC 7011](https://www.rfc-editor.org/rfc/rfc7011.txt) and verification of the corresponding source code sections. This is not an audit of every line of code.

Judgment: ○ Compliant / △ Partial / × Non-compliant / ― Not applicable / ? Unverified. Lines without implementation names are common judgments across all three implementations, but the scope of source code verification for C++ is narrower than for C and Rust.

## Correspondence Status (2026-12-23)

| Item (Section) | C | C++ | Rust |
| --- | --- | --- | --- |
| Sequence number and v9 count (3.1, RFC 3954) | Imported | Imported | Imported |
| Count sequence numbers per destination for `-l` (3.1) | Imported | Imported | Imported |
| Send `-l` PSAMP Template to all destinations (8) | N/A | N/A | Imported |
| UTF-8 for interfaceName (6.1.6) | Imported | Unapplied patch | Imported |
| Receive 65535 octets (10) | Imported | N/A | Imported |
| Discard malformed PSAMP (9.1) | Imported | Unapplied patch | Imported |

The 2 items for C++ that were marked as "Unapplied patch" in the correspondence table have now been imported. The remaining unapplied patches/correspondences are: the lower 11 bits of microseconds (6.1.9, 3 implementations), send failure handling for multiple destinations in C (10.2.2), and `-A nano` in Rust. Other non-compliances remain.

## Summary

| Priority | Non-compliance | Strength | Size of work (guess) |
| --- | --- | --- | --- |
| 1 | Cannot configure Template resend interval in C and C++ (8.4) | MUST | Small |
| Done | Truncation of interfaceName can result in invalid UTF-8 (6.1.6) | MUST NOT | Small |
| Done | `-R` receive buffer less than 65535 (10) | MUST | Small |
| 4 | `-R` does not interpret Templates and assumes fixed format (8, 9) | MUST | Medium |
| 5 | No TLS and DTLS (11.1) | MUST | Large. Need to decide whether to support |

Aside from RFC, Rust's `-A nano` outputs elements 154/155 (microseconds) instead of 156/157 (nanoseconds). C and C++ use 156/157. Confirmed by actual output.

## Language-Specific Correspondence Policy

Make rsoftflowd (Rust) a superset of softflowd (C). Items that can be resolved by adjusting parameters are implemented in both C and Rust, and time-consuming features are put into Rust only if implementable.

Categories: "Decided" for requested items, "Proposal" for items tentatively assigned according to this policy. C++ follows C (Decided).

| Order | Item (Section) | C | Rust | Category |
| --- | --- | --- | --- | --- |
| 1 | Cut interfaceName at character boundaries (6.1.6) | Implemented | Implemented (`2f80d5a`) | Decided |
| 1 | Output IE 156/157 with `-A nano` (non-RFC) | Supported | Fixed (`ca6edf7`) | Decided |
| 1 | Set receive buffer to 65535 (10) | Implemented | Implemented (`90010ea`) | Decided |
| 1 | Zero out the lower 11 bits of microsecond fractional part (6.1.9) | Implemented (`0072`) | Implemented (`8aa099e`) | Decided |
| 1 | Inspect received Length (9.1) | Implemented | Implemented (`0c2abc4`) | Decided |
| 1 | Continue processing remaining destinations even if sending fails for one (10.2.2) | Fixed (`c-0010`) | Supported | Decided |
| 2 | Specify Template resend interval (8.4) | Add option | Specifiable without `--config` | Proposal |
| 2 | Lower limit of maximum payload length to 512 (10.3.3) | Implemented | Implemented | Decided |
| 2 | Send Template multiple times before Data (8.4) | Implemented | Implemented | Proposal |
| 2 | Resend Template even when there is no data to send (8.4) | Implemented | Implemented | Proposal |
| 2 | Use 4739 when port is omitted (10.1) | Implemented | Implemented | Proposal |
| 2 | Record sequence number gaps received (9) | Implemented | Implemented | Proposal |
| 3 | Interpret Template with `-R` and handle unknown IEs (8, 9) | Keep fixed format | Implemented | Proposal |
| 3 | SCTP reconnection (10.2.4) | Not supported | Implemented | Proposal |
| 3 | PMTU discovery (10.3.3) | Not supported | Implemented | Proposal |
| 4 | TLS, DTLS (11.1) | Not supported | Implemented | Decided |
| 4 | PR-SCTP (10.1) | Not supported | Implemented | Decided |

Export Time (3.1) for `-a` is proposed not to be changed as it is the intended behavior of the option. Rust-only features will ensure output matches C byte-for-byte unless specified otherwise (Proposal).

### Notes When Setting to 512 Octets

The first message of the C version combined headers, Templates, and Options, totaling 420 without options, 484 with `-b`, and 644 with `-x 10 -b`. Since there are combinations exceeding 512, lowering the lower limit requires processing to split Templates across multiple messages. Parameter changes alone are not enough.

Decided: Templates that do not fit will be split into multiple messages. The default remains 1428, and a warning is issued only for IPFIX when the RFC value of 512 (10.3.3, SHOULD) is used because PMTU is unknown.

### Implementation Prospects for Rust-Only Features

| Feature | Prospect | Unverified Points |
| --- | --- | --- |
| TLS | Expected to be implemented with `rustls` | Feasibility of adding dependency libraries |
| DTLS | Expected to be implemented with `openssl` crate | Dependency on OpenSSL. Rust-native implementations unevaluated |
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
| 6.1.6 | Do not send invalid UTF-8 strings | MUST NOT | ○ | Supported: cut at character boundaries (C++ awaiting cpp-0003) |
| 6.1.9 | Microsecond time in NTP format | Definition | ○ | |
| 6.1.9 | Lower 11 bits of fractional part should be 0 | SHOULD | ○ | Supported (awaiting c-0006, cpp-0005, 0072). Layout path masked in 448a216 |
| 6.2 | Do not use reduced-size encoding for time types, etc. | MUST NOT | ○ | Length of output IEs 150-157 is as specified |

## Chapter 7 Variable-Length Information Elements

Variable-length information elements are not used, so not applicable (―).

## Chapter 8 Template Management

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 8 | Send Template before Data | SHOULD | ○ | Template comes first in the same message |
| 8 | Send Options Template and related Templates in the same message | SHOULD | ○ | |
| 8.2 | Data Export Time must not precede Template | MUST NOT | ○ | |
| 8.3 | Send SCTP Templates reliably with ordered delivery | MUST | ○ | Normal stream transmission |
| 8.4 | Periodically resend Templates in UDP | MUST | △ | Every 16 messages, etc. No resending when no data is sent |
| 8.4 | Can configure resend interval | MUST | C, C++: ×　Rust: △ | Rust can configure only when using `--config` |
| 8.4 | Send multiple times in separate message before Data | SHOULD | × | Only once |
| 8.4 | Do not send Template Withdrawal in UDP | MUST NOT | ○ | |

## Chapter 9 Receiving Side (PSAMP Reception with `-R`)

`softflowd_collector` has not been checked.

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 9 | Listen for connections from Exporter | MUST | ○ | UDP only |
| 8, 9 | Save received Templates and interpret using them | MUST | × | Does not read Templates, assumes fixed format of ID 3072 |
| 9 | Accept padding, record unknown IEs | MUST | × | Due to fixed format |
| 9 | Record sequence number gaps | SHOULD | × | Does not check sequence numbers |
| 9.1 | Discard and record malformed messages | MUST / SHOULD | △ | Inspects Length and discards (C++ awaiting cpp-0004). C++ does not record |

## Chapter 10 Transport

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 10 | Receiver handles up to 65535 octets | MUST | ○ | Supported: C and Rust 65535, C++ 65536 |
| 10.1 | Implement SCTP using PR-SCTP | MUST | △ | SCTP can be used, but partial reliability is not specified. Interpretation check needed |
| 10.1 | Connect to port 4739 or 4740 by default | Description | △ | Port specification mandatory with `-n` (C) |
| 10.1 | Can change port | MUST | ○ | |
| 10.2.2 | Account discarded records in sequence numbers | MUST | △ | C uses c-0007 and c-0008 (awaiting), ignoring failures and continuing like Rust (except `-l`). Failed amount counted as dropped (c-0010) |
| 10.2.4 | Attempt reconnection after SCTP disconnection | SHOULD | × | Connects only at startup (C, Rust) |
| 10.3.2 | Attach UDP checksum | MUST | ○ | OS default behavior (unverified) |
| 10.3.3 | Configure not to exceed PMTU | MUST | △ | Size can be specified, but PMTU is not checked |
| 10.3.3 | Max 512 octets if PMTU unknown | SHOULD | △ | Default is 1428. Sizes down to 512 can be specified; templates that do not fit are sent in several messages |
| 10.4.1 | Count discarded records in TCP | MUST | △ | c-0010, cpp-0007, 0075 (awaiting), adds unsent records to drop count per destination. Not reported to Collector. PSAMP not counted |

## Chapters 11 and 12 Security and Management

| Section | Requirement | Strength | Judgment | Status |
| --- | --- | --- | --- | --- |
| 11.1 | Support TLS 1.1 for TCP, DTLS 1.0 for UDP and SCTP | MUST | × | No encryption feature |
| 11.2–11.8 | Authentication, attack mitigation, privacy, etc. | — | ? | Text not checked |
| 12 | Management considerations | — | ? | Text not checked |

## Not Included in This Table

PSAMP (RFC 5475–5477), Biflow (RFC 5103), Information Element definitions (IANA), and NetFlow v9 (RFC 3954) overall have not been checked.
