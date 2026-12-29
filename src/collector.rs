// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The decoder and the output of the flow collector `rsoftflowd_collector`.
//!
//! The collector prints the NetFlow v1, v5, v9 and IPFIX flows that arrive on a UDP port, as CSV
//! with the column names of `nfdump -o csv`, or with `-t` as the text lines of the old
//! `collector.pl`. It does the same as the Python collector `tools/softflowd_collector.py` and
//! the C collector `softflowd_collector.c`, and needs no Python or Perl.
//!
//! Original: `softflowd_collector.c`.
use crate::ie::{self, IeType};
use crate::wire::{
    NETFLOW_RECORD_SIZE, NetflowV1Header, NetflowV1Record, NetflowV5Header, NetflowV5Record, member,
};
use chrono::{Local, TimeZone};
use std::collections::{BTreeMap, HashMap};
use std::mem::{offset_of, size_of};
use std::net::SocketAddr;

/// The header line of the CSV output.
///
/// Original: `CSV_HEADER`.
pub const COLLECTOR_CSV_HEADER: &str = "ts,te,td,sa,da,sp,dp,pr,flg,stos,ipkt,ibyt,in,out,x";

// Field types shared by NetFlow v9 and IPFIX (RFC 3954 and the IANA IPFIX registry); only the
// ones that are mapped to a CSV column.
const T_OCTETS: u16 = 1;
const T_PACKETS: u16 = 2;
const T_PROTO: u16 = 4;
const T_TOS: u16 = 5;
const T_TCP_FLAGS: u16 = 6;
const T_SPORT: u16 = 7;
const T_SRC4: u16 = 8;
const T_INPUT: u16 = 10;
const T_DPORT: u16 = 11;
const T_DST4: u16 = 12;
const T_OUTPUT: u16 = 14;
const T_LAST: u16 = 21;
const T_FIRST: u16 = 22;
const T_SRC6: u16 = 27;
const T_DST6: u16 = 28;
const T_ICMP4: u16 = 32;
const T_ICMP6: u16 = 139;
const T_FLOW_START_MS: u16 = 152;
const T_FLOW_END_MS: u16 = 153;
const T_SYSTEM_INIT_MS: u16 = 160;
/// Enterprise number of the reverse elements of a biflow (RFC 5103).
const PEN_REVERSE: u32 = 29305;

/// The name in the x column of an enterprise element: rpkt, rbyt, rflg, rtos or r<number>
/// for the reverse direction of a biflow, else e<enterprise number>.<number>.
///
/// Original: `enterprise_key()`.
fn enterprise_key(pen: u32, field_type: u16) -> String {
    if pen != PEN_REVERSE {
        return format!("e{pen}.{field_type}");
    }
    match field_type {
        2 => "rpkt".to_string(),
        1 => "rbyt".to_string(),
        6 => "rflg".to_string(),
        5 => "rtos".to_string(),
        _ => format!("r{field_type}"),
    }
}

/// The length of a variable length field in a template (RFC 7011).
const VARIABLE_LEN: u16 = 0xFFFF;
/// The earliest time (in ms) that is shown: year 1.
const MS_MIN: i64 = -62_135_596_800_000;
/// The latest time (in ms) that is shown: year 9999.
const MS_MAX: i64 = 253_402_300_799_999;

/// A flow that the collector decoded.
///
/// Original: `struct flow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorFlow {
    /// Source address.
    pub sa: String,
    /// Destination address.
    pub da: String,
    /// Source port.
    pub sp: u64,
    /// Destination port (ICMP type and code for ICMP).
    pub dp: u64,
    /// Protocol.
    pub pr: u64,
    /// TCP flags.
    pub flg: u64,
    /// Type of service.
    pub stos: u64,
    /// Packets.
    pub ipkt: u64,
    /// Octets.
    pub ibyt: u64,
    /// Input interface.
    pub input: u64,
    /// Output interface.
    pub output: u64,
    /// Start, in ms since the epoch, when it is known and can be shown.
    pub first_ms: Option<i64>,
    /// End, in ms since the epoch, when it is known and can be shown.
    pub last_ms: Option<i64>,
    /// Start, in ms of the uptime of the exporter, when it sent one.
    pub first_up: Option<u64>,
    /// End, in ms of the uptime of the exporter, when it sent one.
    pub last_up: Option<u64>,
    /// The names and values of the last column ("x"), in the order of the output.
    pub extra: BTreeMap<String, String>,
}

impl Default for CollectorFlow {
    fn default() -> Self {
        CollectorFlow {
            sa: "0.0.0.0".to_string(),
            da: "0.0.0.0".to_string(),
            sp: 0,
            dp: 0,
            pr: 0,
            flg: 0,
            stos: 0,
            ipkt: 0,
            ibyt: 0,
            input: 0,
            output: 0,
            first_ms: None,
            last_ms: None,
            first_up: None,
            last_up: None,
            extra: BTreeMap::new(),
        }
    }
}

/// What is known of the datagram that was decoded last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectorHeader {
    /// 1, 5, 9 or 10 (IPFIX).
    pub version: u16,
    /// The sequence number, when the version has one.
    pub seq: Option<u32>,
}

/// The type and the length of a field of a template.
#[derive(Debug, Clone, Copy)]
struct Spec {
    /// The type of the field.
    field_type: u16,
    /// Its length; `VARIABLE_LEN` for a variable length (RFC 7011).
    len: u16,
    /// Enterprise number; 0 for the elements of IANA.
    pen: u32,
}

/// A template, or an options template.
#[derive(Debug, Clone)]
struct Template {
    /// It is an options template.
    options: bool,
    /// The fields, in the order of the records.
    fields: Vec<Spec>,
}

/// A field of a data record: the type and the value, which may be cut by the end of the set.
struct RawField<'a> {
    /// The type of the field.
    field_type: u16,
    /// The value.
    value: &'a [u8],
    /// Enterprise number; 0 for IANA.
    pen: u32,
}

/// How the times of a flow are worked out.
#[derive(Debug, Clone, Copy, Default)]
struct TimeContext {
    /// NetFlow v9: the uptime and the export time are given.
    is_v9: bool,
    /// `sysUpTime` of the v9 header.
    uptime_ms: u32,
    /// The export time, in ms.
    export_ms: i64,
    /// IPFIX: the `systemInitTimeMilliseconds` of the exporter.
    sysinit: Option<u64>,
}

/// What a data set belongs to.
struct DataSet<'a> {
    /// The address that sent the datagram.
    exporter: &'a str,
    /// The observation domain.
    domain: u32,
    /// How the times of a flow are worked out.
    tc: TimeContext,
}

/// Why a datagram is not decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// It is dropped; the note says why.
    Dropped,
    /// It cannot be read.
    Malformed,
}

/// The key of a template: version, exporter, observation domain and Template ID.
type TemplateKey = (u16, String, u32, u16);

/// A field of a data record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorField {
    /// Information Element number.
    pub field_type: u16,
    /// Enterprise number; 0 for the elements of IANA.
    pub pen: u32,
    /// The value.
    pub value: Vec<u8>,
}

/// An IPFIX data record, for a caller that asked for them with `keep_records()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorRecord {
    /// Export time of its message.
    pub export_time: u32,
    /// Its fields.
    pub fields: Vec<CollectorField>,
}

/// A decoder of NetFlow v1, v5, v9 and IPFIX datagrams; it keeps the templates of the exporters
/// between the datagrams.
///
/// After `feed()`, `notes()` holds why a datagram or a data set was dropped (the messages of
/// `collector.pl`), and `header()` the version and the sequence number of the datagram (`None`
/// when it was dropped).
///
/// Original: `struct decoder`, `decoder_feed()`.
#[derive(Debug, Default)]
pub struct CollectorDecoder {
    templates: HashMap<TemplateKey, Template>,
    sysinits: HashMap<(String, u32), u64>,
    notes: Vec<String>,
    header: Option<CollectorHeader>,
    /// Data Records of the last datagram.
    records: u32,
    /// A data set of the last datagram had no template, so that not all were counted.
    records_unknown: bool,
    /// Source port of the datagram.
    source_port: u16,
    /// The IPFIX data records of the last datagram, if they are wanted.
    kept: Option<Vec<CollectorRecord>>,
    /// The Biflow records of the last datagram that had no direction key.
    dropped_biflows: u32,
}

/// Exporter address and source port, observation domain and version of a sequence.
type SequenceKey = (SocketAddr, u32, u16);

/// The sequence numbers expected next, for `--log-sequence-gaps` (RFC 7011 section 9).
#[derive(Debug, Default)]
pub struct SequenceTracker {
    next: HashMap<SequenceKey, u32>,
}

impl SequenceTracker {
    /// Checks the datagram that `decoder` has just decoded, and describes a gap.
    ///
    /// IPFIX counts Data Records, `NetFlow` v5 counts flows and `NetFlow` v9 counts datagrams.
    /// Nothing is expected after an IPFIX message whose records could not all be counted.
    ///
    /// Original: `check_sequence()`.
    pub fn check(
        &mut self,
        decoder: &CollectorDecoder,
        data: &[u8],
        from: SocketAddr,
    ) -> Option<String> {
        let header = decoder.header()?;
        let seq = header.seq?;
        let (domain, step) = match header.version {
            10 => (be32(data, 12), decoder.records),
            9 => (be32(data, 16), 1),
            // Engine type and engine ID; the count of flows.
            _ => (u32::from(be16(data, 20)), u32::from(be16(data, 2))),
        };
        let key = (from, domain, header.version);
        let gap = self
            .next
            .get(&key)
            .filter(|&&expected| expected != seq)
            .map(|expected| {
                format!(
                    "Sequence gap (v.{}, {} port {}, domain {domain}): expected {expected}, got {seq}",
                    header.version,
                    from.ip(),
                    from.port()
                )
            });
        if header.version == 10 && decoder.records_unknown {
            self.next.remove(&key);
        } else {
            self.next.insert(key, seq.wrapping_add(step));
        }
        gap
    }
}

fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn be64(b: &[u8], off: usize) -> u64 {
    (u64::from(be32(b, off)) << 32) | u64::from(be32(b, off + 4))
}

/// Reads a big-endian number of up to 8 octets.
fn be_n(value: &[u8]) -> u64 {
    value.iter().fold(0, |v, &b| (v << 8) | u64::from(b))
}

fn format_ipv4(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Makes the text of a raw field value: a number of up to 8 octets in decimal, longer values in
/// hex.
///
/// Original: `raw_value()`.
fn raw_value(value: &[u8]) -> String {
    if value.len() <= 8 {
        return be_n(value).to_string();
    }
    value.iter().map(|b| format!("{b:02x}")).collect()
}

/// Sets a start or end time from a number of ms, if it can be shown.
///
/// Original: `set_time_i64()`.
fn set_time(dst: &mut Option<i64>, v: i64) {
    *dst = (MS_MIN..=MS_MAX).contains(&v).then_some(v);
}

/// Sets a start or end time from an unsigned number of ms, if it can be shown.
///
/// Original: `set_time_u64()`.
fn set_time_u64(dst: &mut Option<i64>, v: u64) {
    *dst = i64::try_from(v).ok().filter(|&ms| ms <= MS_MAX);
}

/// Makes the text of an IPv6 address as Python's `ipaddress` module does (up to Python 3.12): the
/// longest run of zero groups of two or more is `::` (the first one when they are equally long),
/// and a mapped IPv4 address is not shown in dotted form.
///
/// Original: `format_ipv6()`.
pub fn format_ipv6(bytes: &[u8; 16]) -> String {
    let groups: Vec<u16> = bytes
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    let (mut start, mut len, mut best_start, mut best_len) = (None, 0usize, 0usize, 0usize);
    for (i, &g) in groups.iter().enumerate() {
        if g == 0 {
            len += 1;
            let s = *start.get_or_insert(i);
            if len > best_len {
                best_start = s;
                best_len = len;
            }
        } else {
            len = 0;
            start = None;
        }
    }
    let compress = best_len > 1;
    let mut out = String::new();
    for (i, &g) in groups.iter().enumerate() {
        if compress && i >= best_start && i < best_start + best_len {
            if i == best_start {
                if i == 0 {
                    out.push(':');
                }
                out.push(':');
            }
            continue;
        }
        out.push_str(&format!("{g:x}"));
        if i != 7 {
            out.push(':');
        }
    }
    out
}

/// Makes the UTC date and time of a time in ms: `2026-11-29 12:00:00.123`.
///
/// `ms` is milliseconds since the epoch (years 1 to 9999).
///
/// Original: `format_utc()`.
pub fn format_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs - days * 86400;

    // Civil date from the days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{:03}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms - secs * 1000
    )
}

/// Makes a line of CSV of a flow (without the newline).
///
/// Original: `print_csv_row()`.
pub fn csv_row(flow: &CollectorFlow) -> String {
    let ts = flow.first_ms.map_or("-".to_string(), format_utc);
    let te = flow.last_ms.map_or("-".to_string(), format_utc);
    let td = match (flow.first_ms, flow.last_ms) {
        (Some(first), Some(last)) => {
            let diff = last - first;
            let a = diff.unsigned_abs();
            format!(
                "{}{}.{:03}",
                if diff < 0 { "-" } else { "" },
                a / 1000,
                a % 1000
            )
        }
        _ => "-".to_string(),
    };
    let extra = if flow.extra.is_empty() {
        "-".to_string()
    } else {
        flow.extra
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(";")
    };
    format!(
        "{ts},{te},{td},{},{},{},{},{},{},{},{},{},{},{},{extra}",
        flow.sa,
        flow.da,
        flow.sp,
        flow.dp,
        flow.pr,
        flow.flg,
        flow.stos,
        flow.ipkt,
        flow.ibyt,
        flow.input,
        flow.output
    )
}

/// Makes the text of a time in ms as `collector.pl` does: `1y2w3d4h5m6s.789`.
///
/// The milliseconds and the seconds are always there; a larger unit only when it is not zero.
/// (`collector.pl` printed the years from the weeks; here they are the years.)
///
/// Original: `format_uptime()`.
pub fn format_uptime(ms: u64) -> String {
    let mut t = ms / 1000;
    let mut out = format!("{}s.{:03}", t % 60, ms % 1000);
    t /= 60;
    for (unit, size) in [('m', 60), ('h', 24), ('d', 7), ('w', 52)] {
        let part = t % size;
        if part != 0 {
            out = format!("{part}{unit}{out}");
        }
        t /= size;
    }
    if t != 0 {
        out = format!("{t}y{out}");
    }
    out
}

/// The local time of now as `collector.pl` puts it before a line: `2026-11-29T12:00:00`.
///
/// Original: `format_stamp()`.
pub fn text_timestamp() -> String {
    Local::now().format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// Makes the text of the start or the end of a flow for `-t`: the uptime as `collector.pl` prints
/// it, the local time when the exporter sends absolute times, `-` without a time.
///
/// Original: `format_text_time()`.
fn text_time(up: Option<u64>, ms: Option<i64>) -> String {
    if let Some(up) = up {
        return format_uptime(up);
    }
    let Some(ms) = ms else {
        return "-".to_string();
    };
    let whole = ms.div_euclid(1000);
    match Local.timestamp_opt(whole, 0).single() {
        Some(t) => format!("{}.{:03}", t.format("%Y-%m-%dT%H:%M:%S"), ms - whole * 1000),
        None => "-".to_string(),
    }
}

/// Makes an address and a port: `[addr]:port` for IPv6.
///
/// Original: `format_endpoint()`.
fn endpoint(addr: &str, port: u64) -> String {
    if addr.contains(':') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

/// The lines of a datagram for `-t`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CollectorText {
    /// The lines for the standard output: a `HEADER` line, then a line for each flow.
    pub out: Vec<String>,
    /// The lines for the standard error: why the datagram, or a data set of it, was dropped.
    pub err: Vec<String>,
}

/// Decodes a datagram and makes its lines as `collector.pl` prints them.
///
/// `stamp` returns the time that starts a line; it is called for each line.
///
/// Original: `print_text()`.
pub fn datagram_to_text(
    decoder: &mut CollectorDecoder,
    data: &[u8],
    exporter: &str,
    stamp: &dyn Fn() -> String,
) -> CollectorText {
    let mut text = CollectorText::default();
    let flows = decoder.feed(data, exporter);
    for note in decoder.notes() {
        text.err.push(format!("{} {note}", stamp()));
    }
    let Some(header) = decoder.header() else {
        return text;
    };
    let mut line = format!(
        "{} HEADER v.{} ({} flow{})",
        stamp(),
        header.version,
        flows.len(),
        if flows.len() == 1 { "" } else { "s" }
    );
    if let Some(seq) = header.seq {
        line.push_str(&format!(" seq {seq}"));
    }
    text.out.push(line);
    for f in &flows {
        text.out.push(format!(
            "{} from {exporter} started {} finish {} proto {} {} > {} {} packets {} octets",
            stamp(),
            text_time(f.first_up, f.first_ms),
            text_time(f.last_up, f.last_ms),
            f.pr,
            endpoint(&f.sa, f.sp),
            endpoint(&f.da, f.dp),
            f.ipkt,
            f.ibyt
        ));
    }
    text
}

impl CollectorDecoder {
    /// Makes a decoder that knows no template.
    pub fn new() -> Self {
        Self::default()
    }

    /// The reasons why a datagram or a data set of the last datagram was dropped, in the order in
    /// which they came up.
    pub fn dropped_biflows(&self) -> u32 {
        self.dropped_biflows
    }

    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// The version and the sequence number of the last datagram; `None` when it was dropped.
    pub fn header(&self) -> Option<CollectorHeader> {
        self.header
    }

    /// Keeps the IPFIX data records of each datagram for `take_records()`.
    pub fn keep_records(&mut self) {
        self.kept = Some(Vec::new());
    }

    /// The data records of the last datagram; none if it was discarded.
    pub fn take_records(&mut self) -> Vec<CollectorRecord> {
        let kept = self.kept.as_mut().map(std::mem::take).unwrap_or_default();
        if self.header.is_some() {
            kept
        } else {
            Vec::new()
        }
    }

    /// Sets the source port of the datagrams that are decoded next.
    pub fn set_source_port(&mut self, port: u16) {
        self.source_port = port;
    }

    /// Decodes one datagram; `exporter` is the address that sent it, as text.
    ///
    /// The result is empty when the datagram is dropped, and also when a data set of a datagram
    /// is malformed.
    ///
    /// Original: `decoder_feed()`.
    pub fn feed(&mut self, data: &[u8], exporter: &str) -> Vec<CollectorFlow> {
        self.notes.clear();
        self.header = None;
        if let Some(kept) = self.kept.as_mut() {
            kept.clear();
        }
        self.records = 0;
        self.records_unknown = false;
        self.dropped_biflows = 0;
        if data.len() < 16 {
            // Shorter than the header of any version.
            self.notes
                .push(format!("Short packet received: {} < 16", data.len()));
            return Vec::new();
        }
        let version = be16(data, 0);
        let mut flows = Vec::new();
        let result = match version {
            1 | 5 => self.decode_fixed(data, version, &mut flows),
            9 => self.decode_v9(data, exporter, &mut flows),
            10 => self.decode_ipfix(data, exporter, &mut flows),
            _ => {
                self.notes
                    .push(format!("Unsupported netflow version {version}"));
                return Vec::new();
            }
        };
        match result {
            Ok(()) => flows,
            Err(stop) => {
                if stop == Stop::Malformed {
                    self.notes
                        .push(format!("Malformed NetFlow v.{version} packet"));
                }
                self.header = None;
                Vec::new()
            }
        }
    }

    /// Decodes NetFlow v1 and v5, which have a header of a fixed length and records of one size.
    ///
    /// Original: `decode_fixed()`.
    fn decode_fixed(
        &mut self,
        data: &[u8],
        version: u16,
        out: &mut Vec<CollectorFlow>,
    ) -> Result<(), Stop> {
        let hdr_len = if version == 1 {
            size_of::<NetflowV1Header>()
        } else {
            size_of::<NetflowV5Header>()
        };
        let count = usize::from(be16(data, 2));
        let (uptime, secs, nsecs) = (be32(data, 4), be32(data, 8), be32(data, 12));
        let need = hdr_len + count * NETFLOW_RECORD_SIZE;

        if data.len() < need {
            self.notes.push(format!(
                "Short Netflow v.{version} packet: {} < {need}",
                data.len()
            ));
            return Err(Stop::Dropped);
        }
        self.header = Some(CollectorHeader {
            version,
            seq: (version == 5).then(|| be32(data, offset_of!(NetflowV5Header, flow_sequence))),
        });
        let base = i64::from(secs) * 1000 + i64::from(nsecs / 1_000_000);
        for i in 0..count {
            let off = hdr_len + i * NETFLOW_RECORD_SIZE;
            let rec = &data[off..off + NETFLOW_RECORD_SIZE];
            let (first, last) = (
                be32(rec, offset_of!(NetflowV5Record, first)),
                be32(rec, offset_of!(NetflowV5Record, last)),
            );
            let mut f = CollectorFlow {
                sa: format_ipv4(&rec[member!(source_address)]),
                da: format_ipv4(&rec[member!(destination_address)]),
                sp: u64::from(be16(rec, offset_of!(NetflowV5Record, source_port))),
                dp: u64::from(be16(rec, offset_of!(NetflowV5Record, destination_port))),
                ipkt: u64::from(be32(rec, offset_of!(NetflowV5Record, packets))),
                ibyt: u64::from(be32(rec, offset_of!(NetflowV5Record, octets))),
                input: u64::from(be16(rec, offset_of!(NetflowV5Record, input_interface))),
                output: u64::from(be16(rec, offset_of!(NetflowV5Record, output_interface))),
                ..CollectorFlow::default()
            };
            if version == 1 {
                f.pr = u64::from(rec[offset_of!(NetflowV1Record, protocol)]);
                f.stos = u64::from(rec[offset_of!(NetflowV1Record, tos)]);
                f.flg = u64::from(rec[offset_of!(NetflowV1Record, tcp_flags)]);
            } else {
                f.flg = u64::from(rec[offset_of!(NetflowV5Record, tcp_flags)]);
                f.pr = u64::from(rec[offset_of!(NetflowV5Record, protocol)]);
                f.stos = u64::from(rec[offset_of!(NetflowV5Record, tos)]);
                f.extra.insert(
                    "src_as".to_string(),
                    be16(rec, offset_of!(NetflowV5Record, source_as)).to_string(),
                );
                f.extra.insert(
                    "dst_as".to_string(),
                    be16(rec, offset_of!(NetflowV5Record, destination_as)).to_string(),
                );
                f.extra.insert(
                    "src_mask".to_string(),
                    rec[offset_of!(NetflowV5Record, source_mask)].to_string(),
                );
                f.extra.insert(
                    "dst_mask".to_string(),
                    rec[offset_of!(NetflowV5Record, destination_mask)].to_string(),
                );
            }
            f.extra
                .insert("nexthop".to_string(), format_ipv4(&rec[member!(next_hop)]));
            set_time(
                &mut f.first_ms,
                base - i64::from(uptime.wrapping_sub(first)),
            );
            set_time(&mut f.last_ms, base - i64::from(uptime.wrapping_sub(last)));
            f.first_up = Some(u64::from(first));
            f.last_up = Some(u64::from(last));
            out.push(f);
        }
        Ok(())
    }

    /// Makes a flow from the fields of a v9 or IPFIX data record.
    ///
    /// Original: `flow_from_fields()`.
    fn flow_from_fields(rec: &[RawField], tc: &TimeContext) -> CollectorFlow {
        let mut f = CollectorFlow::default();
        let mut icmp: Option<u64> = None;
        let (mut first, mut last): (Option<u64>, Option<u64>) = (None, None);

        for field in rec {
            let (t, v) = (field.field_type, field.value);
            let len = v.len();
            // RFC 7011 section 6.1.9: the low 11 bits of a dateTimeMicroseconds value are
            // ignored.  The reverse of an element (RFC 5103) has the same type.
            let masked;
            let v = if !tc.is_v9
                && (field.pen == 0 || field.pen == PEN_REVERSE)
                && ie::by_id(t).is_some_and(|ie| ie.ty == IeType::DateTimeMicroseconds)
                && len == 8
            {
                masked = (be64(v, 0) & !0x7ff).to_be_bytes();
                &masked[..]
            } else {
                v
            };
            // An enterprise element is not the IANA one with the same number.
            if field.pen != 0 {
                f.extra.insert(enterprise_key(field.pen, t), raw_value(v));
                continue;
            }
            if (t == T_SRC4 || t == T_DST4) && len == 4 {
                *(if t == T_SRC4 { &mut f.sa } else { &mut f.da }) = format_ipv4(v);
            } else if let (T_SRC6 | T_DST6, Ok(b)) = (t, <&[u8; 16]>::try_from(v)) {
                *(if t == T_SRC6 { &mut f.sa } else { &mut f.da }) = format_ipv6(b);
            } else if len <= 8
                && matches!(
                    t,
                    T_SPORT
                        | T_DPORT
                        | T_PROTO
                        | T_TCP_FLAGS
                        | T_TOS
                        | T_PACKETS
                        | T_OCTETS
                        | T_INPUT
                        | T_OUTPUT
                )
            {
                let n = be_n(v);
                match t {
                    T_SPORT => f.sp = n,
                    T_DPORT => f.dp = n,
                    T_PROTO => f.pr = n,
                    T_TCP_FLAGS => f.flg = n,
                    T_TOS => f.stos = n,
                    T_PACKETS => f.ipkt = n,
                    T_OCTETS => f.ibyt = n,
                    T_INPUT => f.input = n,
                    _ => f.output = n,
                }
            } else if (t == T_ICMP4 || t == T_ICMP6) && len == 2 {
                icmp = Some(u64::from(be16(v, 0)));
            } else if t == T_FIRST && len == 4 {
                first = Some(u64::from(be32(v, 0)));
            } else if t == T_LAST && len == 4 {
                last = Some(u64::from(be32(v, 0)));
            } else if t == T_FLOW_START_MS && len == 8 {
                set_time_u64(&mut f.first_ms, be64(v, 0));
            } else if t == T_FLOW_END_MS && len == 8 {
                set_time_u64(&mut f.last_ms, be64(v, 0));
            } else {
                f.extra.insert(format!("t{t}"), raw_value(v));
            }
        }
        if let Some(icmp) = icmp {
            if f.pr == 1 || f.pr == 58 {
                f.dp = icmp; // nfdump shows type * 256 + code here
            } else {
                f.extra.insert("icmp".to_string(), icmp.to_string());
            }
        }
        for (rel, dst, name) in [
            (first, &mut f.first_ms, "up_first"),
            (last, &mut f.last_ms, "up_last"),
        ] {
            let Some(rel) = rel else {
                continue;
            };
            if let Some(sysinit) = tc.sysinit {
                *dst = i64::try_from(sysinit)
                    .ok()
                    .and_then(|s| s.checked_add(rel as i64))
                    .filter(|ms| (MS_MIN..=MS_MAX).contains(ms));
            } else if tc.is_v9 {
                let up = tc.uptime_ms.wrapping_sub(rel as u32);
                set_time(dst, tc.export_ms - i64::from(up));
            } else {
                *dst = None;
                f.extra.insert(name.to_string(), rel.to_string());
            }
        }
        f.first_up = first;
        f.last_up = last;
        f
    }

    /// Splits a data set into records, and makes a flow of each (or notes the system init time
    /// of an options record).
    ///
    /// A record may be cut by the end of the set (the field is then short); a variable length
    /// that cannot be read is an error.
    ///
    /// Original: `decode_records()`.
    fn decode_records(
        sysinits: &mut HashMap<(String, u32), u64>,
        body: &[u8],
        tmpl: &Template,
        is_options: bool,
        set: &DataSet,
        out: &mut Vec<CollectorFlow>,
        // The count of records, and, with the export time of the message, the list that
        // wants them.
        (records, dropped, mut kept): (
            &mut u32,
            &mut u32,
            Option<(u32, &mut Vec<CollectorRecord>)>,
        ),
    ) -> Result<(), Stop> {
        let blen = body.len();
        // Each variable length field takes at least one octet of a record.
        let variable = tmpl.fields.iter().filter(|s| s.len == VARIABLE_LEN).count();
        let fixed: usize = tmpl
            .fields
            .iter()
            .filter(|s| s.len != VARIABLE_LEN)
            .map(|s| usize::from(s.len))
            .sum();
        // RFC 5103 section 4: without a source or destination element the directions of a
        // Biflow record cannot be told apart, and the record is not used.
        let no_direction = tmpl.fields.iter().any(|s| s.pen == PEN_REVERSE)
            && !tmpl.fields.iter().any(|s| {
                s.pen == 0
                    && ie::by_id(s.field_type).is_some_and(|ie| {
                        let name = ie.name.to_ascii_lowercase();
                        name.contains("source") || name.contains("destination")
                    })
            });
        let mut tc = set.tc;
        let mut off = 0usize;
        let mut rec: Vec<RawField> = Vec::with_capacity(tmpl.fields.len());

        // What is left and is shorter than any record is padding.
        while off + fixed + variable <= blen && (fixed != 0 || variable != 0) {
            rec.clear();
            for spec in &tmpl.fields {
                let mut flen = usize::from(spec.len);
                if spec.len == VARIABLE_LEN {
                    if off >= blen {
                        return Err(Stop::Malformed);
                    }
                    flen = usize::from(body[off]);
                    off += 1;
                    if flen == 255 {
                        if off + 2 > blen {
                            return Err(Stop::Malformed);
                        }
                        flen = usize::from(be16(body, off));
                        off += 2;
                    }
                }
                if off > blen || flen > blen - off {
                    return Err(Stop::Malformed); // the record passes the end of its set
                }
                let value = &body[off..off + flen];
                rec.push(RawField {
                    field_type: spec.field_type,
                    value,
                    pen: spec.pen,
                });
                off += flen;
            }
            *records += 1;
            if !is_options && no_direction {
                *dropped += 1;
                continue;
            }
            if !is_options && let Some((export_time, list)) = kept.as_mut() {
                list.push(CollectorRecord {
                    export_time: *export_time,
                    fields: rec
                        .iter()
                        .map(|f| CollectorField {
                            field_type: f.field_type,
                            pen: f.pen,
                            value: f.value.to_vec(),
                        })
                        .collect(),
                });
            }
            if is_options {
                for field in &rec {
                    if field.pen == 0
                        && field.field_type == T_SYSTEM_INIT_MS
                        && field.value.len() == 8
                    {
                        sysinits
                            .insert((set.exporter.to_string(), set.domain), be64(field.value, 0));
                    }
                }
            } else {
                if !tc.is_v9 {
                    tc.sysinit = sysinits
                        .get(&(set.exporter.to_string(), set.domain))
                        .copied();
                }
                out.push(Self::flow_from_fields(&rec, &tc));
            }
        }
        Ok(())
    }

    /// Reads the templates of a NetFlow v9 template flowset.
    ///
    /// Original: `decode_v9_templates()`.
    fn decode_v9_templates(
        &mut self,
        body: &[u8],
        exporter: &str,
        domain: u32,
        options: bool,
    ) -> Result<(), Stop> {
        let blen = body.len();
        let mut off = 0usize;
        while off + 4 <= blen {
            let (tid, nspecs, scope_len, opt_len);
            if options {
                if off + 6 > blen {
                    return Err(Stop::Malformed);
                }
                tid = be16(body, off);
                scope_len = usize::from(be16(body, off + 2));
                opt_len = usize::from(be16(body, off + 4));
                off += 6;
                nspecs = (scope_len + opt_len) / 4;
            } else {
                tid = be16(body, off);
                nspecs = usize::from(be16(body, off + 2));
                scope_len = 0;
                opt_len = 0;
                off += 4;
            }
            let mut fields = Vec::new();
            for i in 0..nspecs {
                if off + 4 * i + 4 > blen {
                    return Err(Stop::Malformed);
                }
                fields.push(Spec {
                    pen: 0,
                    field_type: be16(body, off + 4 * i),
                    len: be16(body, off + 4 * i + 2),
                });
            }
            off += if options {
                scope_len + opt_len
            } else {
                4 * nspecs
            };
            self.templates.insert(
                (9, exporter.to_string(), domain, tid),
                Template { options, fields },
            );
            if options && off % 4 == 2 {
                off += 2; // trailing padding of the options template set
            }
        }
        Ok(())
    }

    /// Decodes a NetFlow v9 datagram.
    ///
    /// Original: `decode_v9()`.
    fn decode_v9(
        &mut self,
        data: &[u8],
        exporter: &str,
        out: &mut Vec<CollectorFlow>,
    ) -> Result<(), Stop> {
        let len = data.len();
        if len < 20 {
            return Err(Stop::Malformed);
        }
        let (uptime, secs, domain) = (be32(data, 4), be32(data, 8), be32(data, 16));
        self.header = Some(CollectorHeader {
            version: 9,
            seq: Some(be32(data, 12)),
        });
        let set = DataSet {
            exporter,
            domain,
            tc: TimeContext {
                is_v9: true,
                uptime_ms: uptime,
                export_ms: i64::from(secs) * 1000,
                sysinit: None,
            },
        };
        let mut off = 20usize;
        // Flowset lengths are taken as declared; they need not be multiples of 4.
        while off + 4 <= len {
            let (fsid, flen) = (be16(data, off), usize::from(be16(data, off + 2)));
            if flen < 4 {
                break;
            }
            if off + flen > len {
                return Err(Stop::Malformed);
            }
            let blen = flen - 4;
            let body = &data[off + 4..off + 4 + blen];
            if fsid == 0 || fsid == 1 {
                self.decode_v9_templates(body, exporter, domain, fsid == 1)?;
            } else if fsid >= 256 {
                match self.templates.get(&(9, exporter.to_string(), domain, fsid)) {
                    None => self.notes.push(format!(
                        "No template {fsid} (v.9, domain {domain}): data set dropped"
                    )),
                    Some(t) if !t.options => {
                        Self::decode_records(
                            &mut self.sysinits,
                            body,
                            t,
                            false,
                            &set,
                            out,
                            (&mut self.records, &mut self.dropped_biflows, None),
                        )?;
                    }
                    Some(_) => {}
                }
            }
            off += flen;
        }
        Ok(())
    }

    /// Reads the templates of an IPFIX template set.
    ///
    /// Original: `decode_ipfix_templates()`.
    fn decode_ipfix_templates(
        &mut self,
        body: &[u8],
        exporter: &str,
        domain: u32,
        options: bool,
    ) -> Result<(), Stop> {
        let blen = body.len();
        let mut off = 0usize;
        while off + 4 <= blen {
            let tid = be16(body, off);
            let nfields = usize::from(be16(body, off + 2));
            let mut fields = Vec::new();

            off += 4;
            // A Template Withdrawal has no field.  It is ignored: only UDP is received
            // (RFC 7011 section 8.4).
            if nfields == 0 {
                continue;
            }
            if options {
                off += 2; // the number of scope fields; they are ordinary fields
            }
            for _ in 0..nfields {
                if off + 4 > blen {
                    return Err(Stop::Malformed);
                }
                let (ie, flen) = (be16(body, off), be16(body, off + 2));
                off += 4;
                let mut pen = 0;
                if ie & 0x8000 != 0 {
                    if off + 4 > blen {
                        return Err(Stop::Malformed);
                    }
                    pen = be32(body, off);
                    off += 4;
                }
                fields.push(Spec {
                    pen,
                    field_type: ie & 0x7FFF,
                    len: flen,
                });
            }
            self.templates.insert(
                (10, exporter.to_string(), domain, tid),
                Template { options, fields },
            );
        }
        Ok(())
    }

    /// Decodes an IPFIX datagram.
    ///
    /// Original: `decode_ipfix()`.
    fn decode_ipfix(
        &mut self,
        data: &[u8],
        exporter: &str,
        out: &mut Vec<CollectorFlow>,
    ) -> Result<(), Stop> {
        // An IPFIX Template belongs to its Transport Session, which over UDP includes the
        // source port (RFC 7011 section 8): the templates are keyed by it.
        let session = format!("{exporter} {}", self.source_port);
        let exporter = session.as_str();
        let len = data.len();
        // A message whose lengths do not agree is discarded as a whole (RFC 7011
        // section 9.1).
        let end = usize::from(be16(data, 2));
        if end < 16 || end > len {
            return Err(Stop::Malformed);
        }
        let (export_time, domain) = (be32(data, 4), be32(data, 12));
        self.header = Some(CollectorHeader {
            version: 10,
            seq: Some(be32(data, 8)),
        });
        let set = DataSet {
            exporter,
            domain,
            tc: TimeContext {
                export_ms: i64::from(export_time) * 1000,
                ..TimeContext::default()
            },
        };
        let mut off = 16usize;
        while off + 4 <= end {
            let (sid, slen) = (be16(data, off), usize::from(be16(data, off + 2)));
            if slen < 4 || off + slen > end {
                return Err(Stop::Malformed);
            }
            let blen = slen - 4;
            let body = &data[off + 4..off + 4 + blen];
            if sid == 2 || sid == 3 {
                self.decode_ipfix_templates(body, exporter, domain, sid == 3)?;
            } else if sid >= 256 {
                match self.templates.get(&(10, exporter.to_string(), domain, sid)) {
                    None => {
                        self.records_unknown = true;
                        self.notes.push(format!(
                            "No template {sid} (v.10, domain {domain}): data set dropped"
                        ));
                    }
                    Some(t) => {
                        Self::decode_records(
                            &mut self.sysinits,
                            body,
                            t,
                            t.options,
                            &set,
                            out,
                            (
                                &mut self.records,
                                &mut self.dropped_biflows,
                                self.kept.as_mut().map(|list| (be32(data, 4), list)),
                            ),
                        )?;
                    }
                }
            }
            off += slen;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPFIX message with a Template of `fields` (enterprise number, id, length) and one
    /// record of it, `record`.
    fn message(fields: &[(u32, u16, u16)], record: &[u8]) -> Vec<u8> {
        let mut template = vec![1, 0, 0, fields.len() as u8];
        for &(pen, id, length) in fields {
            let bit = if pen == 0 { 0 } else { 0x8000 };
            template.extend_from_slice(&(id | bit).to_be_bytes());
            template.extend_from_slice(&length.to_be_bytes());
            if pen != 0 {
                template.extend_from_slice(&pen.to_be_bytes());
            }
        }
        let mut m = vec![0; 16];
        m[1] = 10;
        for (set, body) in [(2u16, &template[..]), (256, record)] {
            m.extend_from_slice(&set.to_be_bytes());
            m.extend_from_slice(&(body.len() as u16 + 4).to_be_bytes());
            m.extend_from_slice(body);
        }
        let length = m.len() as u16;
        m[2..4].copy_from_slice(&length.to_be_bytes());
        m
    }

    #[test]
    fn a_biflow_record_without_a_direction_key_is_dropped() {
        let mut decoder = CollectorDecoder::new();
        let fields = [(0, 4, 1), (PEN_REVERSE, 1, 4)];
        assert!(
            decoder
                .feed(&message(&fields, &[17, 0, 0, 0, 1]), "a")
                .is_empty()
        );
        assert_eq!(decoder.dropped_biflows(), 1);
        let fields = [(0, 7, 2), (PEN_REVERSE, 1, 4)];
        let flows = decoder.feed(&message(&fields, &[0, 53, 0, 0, 0, 1]), "a");
        assert_eq!((flows.len(), decoder.dropped_biflows()), (1, 0));
    }

    #[test]
    fn the_low_bits_of_a_time_in_microseconds_are_ignored() {
        let mut decoder = CollectorDecoder::new();
        let flows = decoder.feed(&message(&[(0, 154, 8)], &0x1fffu64.to_be_bytes()), "a");
        assert_eq!(flows[0].extra["t154"], raw_value(&0x1800u64.to_be_bytes()));
    }
}
