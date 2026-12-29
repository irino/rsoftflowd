// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2019, 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

use crate::collector::{CollectorDecoder, CollectorRecord, SequenceTracker};
use crate::common::{FlowTrackParameters, TimeVal};
use crate::exporter::NetflowTarget;
use crate::exporter::export_common::{
    ipfix_get_max_l4_payload_size, ipfix_idle_templates, template_initial_count,
    template_refresh_packets, template_refresh_seconds,
};
use byteorder::{BigEndian, WriteBytesExt};
use std::collections::HashSet;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Instant;

const PSAMP_SOFTFLOWD_TEMPLATE_ID: u16 = 3072;
const PSAMP_SELECTION_SEQUENCE_ID: u16 = 301;
const PSAMP_OBSERVATION_TIME_MICROSECONDS: u16 = 324;
const PSAMP_SECTION_EXPORTED_OCTETS: u16 = 410;
const PSAMP_DATA_LINK_FRAME_SECTION: u16 = 315;

const PSAMP_FIXED_FIELDS_SIZE: usize = 8 + 8 + 2;

/// The size in octets of the frame section: what is left of a packet of the largest size
/// (`--max-l4-payload-size`) after the IPFIX header, the set header and the fields that precede it.
///
/// Original: `PSAMP_DATALINKFRAME_SIZE` of `psamp.c`, a macro.
pub fn psamp_datalinkframe_size() -> usize {
    ipfix_get_max_l4_payload_size() - 16 - 4 - PSAMP_FIXED_FIELDS_SIZE
}

/// The Data Records sent to each destination: the Sequence Numbers.
static PSAMP_DESTINATION_RECORDS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static PSAMP_PKTS_UNTIL_TEMPLATE: AtomicI32 = AtomicI32::new(-1);
static PSAMP_TEMPLATE_SENT: Mutex<Option<Instant>> = Mutex::new(None);

/// Puts the sequence number and the template counter back to the values of a new process.
/// The tests use it, so that they do not depend on what the other tests exported before.
#[doc(hidden)]
pub fn reset_psamp_state() {
    PSAMP_DESTINATION_RECORDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    PSAMP_PKTS_UNTIL_TEMPLATE.store(-1, Ordering::Relaxed);
}

pub fn psamp_resend_template() {
    let current = PSAMP_PKTS_UNTIL_TEMPLATE.load(Ordering::Relaxed);
    if current > 0 {
        PSAMP_PKTS_UNTIL_TEMPLATE.store(0, Ordering::Relaxed);
    }
}

/// Original: `psamp_init_template()` in `psamp.c`.
fn write_psamp_template(packet: &mut Vec<u8>) {
    // Set ID = 2 (IPFIX Template Set)
    packet.write_u16::<BigEndian>(2).unwrap();
    // Length: 4 (set header) + 4 (template record header) + 4 * 4 (fields) = 24
    packet.write_u16::<BigEndian>(24).unwrap();
    packet
        .write_u16::<BigEndian>(PSAMP_SOFTFLOWD_TEMPLATE_ID)
        .unwrap();
    packet.write_u16::<BigEndian>(4).unwrap(); // 4 fields

    // 1. selectionSequenceId (8 bytes)
    packet
        .write_u16::<BigEndian>(PSAMP_SELECTION_SEQUENCE_ID)
        .unwrap();
    packet.write_u16::<BigEndian>(8).unwrap();

    // 2. observationTimeMicroseconds (8 bytes)
    packet
        .write_u16::<BigEndian>(PSAMP_OBSERVATION_TIME_MICROSECONDS)
        .unwrap();
    packet.write_u16::<BigEndian>(8).unwrap();

    // 3. sectionExportedOctets (2 bytes)
    packet
        .write_u16::<BigEndian>(PSAMP_SECTION_EXPORTED_OCTETS)
        .unwrap();
    packet.write_u16::<BigEndian>(2).unwrap();

    // 4. dataLinkFrameSection (matching C PSAMP_DATALINKFRAME_SIZE)
    packet
        .write_u16::<BigEndian>(PSAMP_DATA_LINK_FRAME_SECTION)
        .unwrap();
    packet
        .write_u16::<BigEndian>(psamp_datalinkframe_size() as u16)
        .unwrap();
}

/// Sends the PSAMP template message `copies` times to every destination.
fn send_template_message(
    target: &NetflowTarget,
    now: TimeVal,
    copies: u32,
    destination_records: &mut Vec<u64>,
) {
    let mut packet = Vec::with_capacity(64);
    packet.write_u16::<BigEndian>(10).unwrap(); // Version (IPFIX)
    packet.write_u16::<BigEndian>(0).unwrap(); // Length (fill at end)
    packet.write_u32::<BigEndian>(now.tv_sec as u32).unwrap();
    packet.write_u32::<BigEndian>(0).unwrap(); // Sequence Number: send_ipfix() sets it
    packet.write_u32::<BigEndian>(0).unwrap(); // Observation Domain ID

    write_psamp_template(&mut packet);

    let len = packet.len() as u16;
    packet[2] = (len >> 8) as u8;
    packet[3] = (len & 0xFF) as u8;
    // Every destination needs the template, also with -l (as C does).
    for _ in 0..copies {
        let _ = target.send_ipfix(&mut packet, 0, false, destination_records);
    }
}

/// Sends the template alone when it is old enough (RFC 7011 section 8.4).  Nothing is sent
/// before it was sent with data.
pub fn send_psamp_idle_template(target: &NetflowTarget, param: &FlowTrackParameters) {
    let timeout = u64::from(template_refresh_seconds());
    if !ipfix_idle_templates() || timeout == 0 {
        return;
    }
    let mut template_sent = PSAMP_TEMPLATE_SENT
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !template_sent.is_some_and(|at| at.elapsed().as_secs() >= timeout) {
        return;
    }
    PSAMP_PKTS_UNTIL_TEMPLATE.store(template_refresh_packets(), Ordering::Relaxed);
    *template_sent = Some(Instant::now());
    drop(template_sent);
    let mut destination_records = PSAMP_DESTINATION_RECORDS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = crate::exporter::active_now(param);
    send_template_message(target, now, 1, &mut destination_records);
}

pub fn send_psamp(
    pkt: &[u8],
    caplen: u32,
    tv: TimeVal,
    target: &NetflowTarget,
    total_packets: u64,
    param: &FlowTrackParameters,
) -> i32 {
    let mut packet = Vec::with_capacity(1500);

    let mut send_template = false;
    let current_pkts = PSAMP_PKTS_UNTIL_TEMPLATE.load(Ordering::Relaxed);
    let mut template_sent = PSAMP_TEMPLATE_SENT
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let timeout = u64::from(template_refresh_seconds());
    let expired = timeout > 0 && template_sent.is_some_and(|at| at.elapsed().as_secs() >= timeout);
    // The number of template messages; see `ipfix_set_template_initial_count()`.
    let mut copies = 1;
    if current_pkts <= 0 || expired {
        if template_sent.is_none() {
            copies = template_initial_count();
        }
        send_template = true;
        PSAMP_PKTS_UNTIL_TEMPLATE.store(template_refresh_packets(), Ordering::Relaxed);
        *template_sent = Some(Instant::now());
    }
    drop(template_sent);
    PSAMP_PKTS_UNTIL_TEMPLATE.fetch_sub(1, Ordering::Relaxed);

    let now = crate::exporter::active_now(param);
    let mut destination_records = PSAMP_DESTINATION_RECORDS
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    if send_template {
        // Send a template packet first
        send_template_message(target, now, copies, &mut destination_records);
    }

    // Prepare PSAMP data packet
    packet.clear();
    packet.write_u16::<BigEndian>(10).unwrap(); // Version
    packet.write_u16::<BigEndian>(0).unwrap(); // Length
    packet.write_u32::<BigEndian>(now.tv_sec as u32).unwrap();
    packet.write_u32::<BigEndian>(0).unwrap(); // Sequence Number: send_ipfix() sets it
    packet.write_u32::<BigEndian>(0).unwrap();

    // Data Set Header
    packet
        .write_u16::<BigEndian>(PSAMP_SOFTFLOWD_TEMPLATE_ID)
        .unwrap();
    packet.write_u16::<BigEndian>(0).unwrap(); // Set length (fill later)
    let set_start = packet.len() - 4;

    // Field 1: selectionSequenceId (8 bytes)
    packet.write_u64::<BigEndian>(total_packets).unwrap();

    // Field 2: observationTimeMicroseconds (8 bytes of NTP timestamp)
    // NTP seconds = tv_sec + 2208988800. Micros scaled to 2^32
    // Note: Retain RFC-compliant NTP fraction calculation ((tv_usec * 2^32) / 1,000,000).
    // The C implementation includes a non-compliant +1µs offset quirk ((tv_usec + 1) * 2^32 / 1,000,000).
    let ntp_sec = (tv.tv_sec + 2208988800) as u32;
    // observationTimeMicroseconds: the low 11 bits are zero (RFC 7011 section 6.1.9).
    let ntp_frac = (((tv.tv_usec as u64 * (1u64 << 32)) / 1_000_000) as u32) & !0x7ff;
    packet.write_u32::<BigEndian>(ntp_sec).unwrap();
    packet.write_u32::<BigEndian>(ntp_frac).unwrap();

    // Field 3: sectionExportedOctets (2 bytes)
    // Match C by exporting the actual captured frame length (caplen), capped at the size of the
    // frame section (PSAMP_DATALINKFRAME_SIZE).
    let frame_size = psamp_datalinkframe_size();
    let copysize = caplen.min(frame_size as u32) as u16;
    packet.write_u16::<BigEndian>(copysize).unwrap();

    // Field 4: dataLinkFrameSection (fixed template field)
    // Match C by zero-padding shorter frames up to the size of the frame section.
    let payload_len = (copysize as usize).min(pkt.len());
    packet.write_all(&pkt[..payload_len]).unwrap();
    if payload_len < frame_size {
        packet
            .write_all(&vec![0; frame_size - payload_len])
            .unwrap();
    }

    // Set lengths
    let total_len = packet.len() as u16;
    packet[2] = (total_len >> 8) as u8;
    packet[3] = (total_len & 0xFF) as u8;

    let set_len = (packet.len() - set_start) as u16;
    packet[set_start + 2] = (set_len >> 8) as u8;
    packet[set_start + 3] = (set_len & 0xFF) as u8;
    let _ = target.send_ipfix(
        &mut packet,
        1,
        target.is_loadbalance,
        &mut destination_records,
    );

    1
}

/// A frame of a record that `-R` received.
#[derive(Debug, PartialEq)]
pub struct PsampFrame {
    pub timestamp: TimeVal,
    /// The length on the wire.
    pub orig_len: u32,
    /// The frame, cut at what was captured.
    pub data: Vec<u8>,
}

/// What one datagram holds.
#[derive(Debug, Default)]
pub struct PsampInput {
    pub frames: Vec<PsampFrame>,
    /// Why the message was discarded.
    pub discarded: Option<String>,
    /// A gap in the sequence numbers before the message.
    pub gap: Option<String>,
    /// Information Elements (enterprise number, identifier) that are not used and are seen
    /// for the first time.
    pub ignored: Vec<(u32, u16)>,
}

/// The IPFIX Information Elements that `-R` reads from a record.
const IE_DATA_LINK_FRAME_SIZE: u16 = 312;
const IE_DATA_LINK_FRAME_SECTION: u16 = 315;
const IE_OBSERVATION_TIME_SECONDS: u16 = 322;
const IE_OBSERVATION_TIME_MILLISECONDS: u16 = 323;
const IE_OBSERVATION_TIME_MICROSECONDS: u16 = 324;
const IE_OBSERVATION_TIME_NANOSECONDS: u16 = 325;
const IE_SECTION_EXPORTED_OCTETS: u16 = 410;

/// The most elements that are remembered as reported, so that a sender cannot make the set
/// grow without limit.
const MAX_IGNORED_ELEMENTS: usize = 256;

/// Whether `psamp_frame()` reads the element.
fn is_used(pen: u32, id: u16) -> bool {
    pen == 0
        && matches!(
            id,
            IE_DATA_LINK_FRAME_SIZE | IE_DATA_LINK_FRAME_SECTION | IE_OBSERVATION_TIME_SECONDS
                ..=IE_OBSERVATION_TIME_NANOSECONDS | IE_SECTION_EXPORTED_OCTETS
        )
}

/// The frame of a record, if it has a dataLinkFrameSection; it is taken to be Ethernet.
fn psamp_frame(record: &CollectorRecord) -> Option<PsampFrame> {
    let mut section = None;
    let (mut frame_size, mut exported) = (0u64, 0u64);
    let mut timestamp = TimeVal {
        tv_sec: i64::from(record.export_time),
        tv_usec: 0,
    };
    for field in record.fields.iter().filter(|f| f.pen == 0) {
        // Integers can have a reduced size.
        let value = field
            .value
            .iter()
            .take(8)
            .fold(0u64, |v, &b| (v << 8) | u64::from(b));
        match field.field_type {
            IE_DATA_LINK_FRAME_SECTION => section = Some(&field.value),
            IE_DATA_LINK_FRAME_SIZE => frame_size = value,
            IE_SECTION_EXPORTED_OCTETS => exported = value,
            IE_OBSERVATION_TIME_SECONDS => {
                timestamp = TimeVal {
                    tv_sec: value as i64,
                    tv_usec: 0,
                };
            }
            IE_OBSERVATION_TIME_MILLISECONDS => {
                timestamp = TimeVal {
                    tv_sec: (value / 1000) as i64,
                    tv_usec: (value % 1000) as i32 * 1000,
                };
            }
            IE_OBSERVATION_TIME_MICROSECONDS | IE_OBSERVATION_TIME_NANOSECONDS
                if field.value.len() == 8 =>
            {
                // The NTP time as C reads it back (conv_ntp_to_unix()): the seconds are
                // 32 bits wide, and the fraction is cut, not rounded.
                // observationTimeMicroseconds: the low 11 bits of the fraction are ignored
                // (RFC 7011 section 6.1.9).
                let mut fraction = value as u32;
                if field.field_type == IE_OBSERVATION_TIME_MICROSECONDS {
                    fraction &= !0x7ff;
                }
                timestamp = TimeVal {
                    tv_sec: ((value >> 32) as u32).wrapping_sub(0x83AA_7E80) as i64,
                    tv_usec: (f64::from(fraction) * 1.0e6 / 4_294_967_296.0) as i32,
                };
            }
            _ => {}
        }
    }
    let section = section?;
    let mut caplen = section.len();
    let mut orig_len = if frame_size != 0 {
        frame_size
    } else {
        caplen as u64
    };
    // A section of a fixed length can be longer than what was captured.
    if exported != 0 {
        orig_len = exported;
        caplen = caplen.min(exported as usize);
    }
    Some(PsampFrame {
        timestamp,
        orig_len: orig_len as u32,
        data: section[..caplen].to_vec(),
    })
}

/// Decodes the datagrams of `-R` with the templates of their senders (RFC 7011 section 8).
/// Every IPFIX data record with a dataLinkFrameSection is used; records that arrive before
/// their template are dropped.
///
/// Original: psamp.c (`recv_psamp()`)
pub struct PsampReceiver {
    decoder: CollectorDecoder,
    sequences: SequenceTracker,
    /// The unused elements that have been reported.
    ignored: HashSet<(u32, u16)>,
}

impl Default for PsampReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl PsampReceiver {
    pub fn new() -> Self {
        let mut decoder = CollectorDecoder::new();
        decoder.keep_records();
        Self {
            decoder,
            sequences: SequenceTracker::default(),
            ignored: HashSet::new(),
        }
    }

    /// The frames of one datagram from `from`.
    pub fn receive(&mut self, data: &[u8], from: SocketAddr) -> PsampInput {
        self.decoder.set_source_port(from.port());
        self.decoder.feed(data, &from.ip().to_string());
        if self.decoder.header().is_none() {
            let why = self.decoder.notes().first().cloned();
            return PsampInput {
                frames: Vec::new(),
                discarded: Some(why.unwrap_or_else(|| "Malformed packet".to_string())),
                gap: None,
                ignored: Vec::new(),
            };
        }
        let records = self.decoder.take_records();
        let mut ignored = Vec::new();
        for field in records.iter().flat_map(|r| &r.fields) {
            let element = (field.pen, field.field_type);
            if !is_used(element.0, element.1)
                && self.ignored.len() < MAX_IGNORED_ELEMENTS
                && self.ignored.insert(element)
            {
                ignored.push(element);
            }
        }
        PsampInput {
            ignored,
            frames: records.iter().filter_map(psamp_frame).collect(),
            discarded: None,
            // RFC 7011 section 9: note lost or reordered messages.
            gap: self.sequences.check(&self.decoder, data, from),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(sets: &[u8]) -> Vec<u8> {
        let mut m = vec![0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(sets);
        let length = m.len() as u16;
        m[2..4].copy_from_slice(&length.to_be_bytes());
        m
    }

    fn set(id: u16, body: &[u8]) -> Vec<u8> {
        let mut s = id.to_be_bytes().to_vec();
        s.extend_from_slice(&(body.len() as u16 + 4).to_be_bytes());
        s.extend_from_slice(body);
        s
    }

    /// The template of softflowd with a frame section of 8 octets.
    fn template() -> Vec<u8> {
        let mut body = Vec::new();
        for value in [3072u16, 4, 301, 8, 324, 8, 410, 2, 315, 8] {
            body.extend_from_slice(&value.to_be_bytes());
        }
        message(&set(2, &body))
    }

    fn data(seconds: u32, fraction: u32, octets: u16) -> Vec<u8> {
        let mut body = 7u64.to_be_bytes().to_vec();
        body.extend_from_slice(&(seconds.wrapping_add(0x83AA_7E80)).to_be_bytes());
        body.extend_from_slice(&fraction.to_be_bytes());
        body.extend_from_slice(&octets.to_be_bytes());
        body.extend_from_slice(&[0xab; 8]);
        message(&set(3072, &body))
    }

    fn from(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[test]
    fn a_record_gives_the_frame_and_its_time_once_the_template_is_known() {
        // C sends 250000 us as (250000 + 1) * 2^32 / 10^6 and reads it back as 250000.
        let fraction = ((250_001f64) * 4_294_967_296.0 * 1.0e-6) as u32;
        let datagram = data(1_700_000_000, fraction, 6);
        let mut receiver = PsampReceiver::new();
        assert!(receiver.receive(&datagram, from(1000)).frames.is_empty());
        assert!(receiver.receive(&template(), from(1000)).frames.is_empty());
        assert!(receiver.receive(&datagram, from(1001)).frames.is_empty());
        let frames = receiver.receive(&datagram, from(1000)).frames;
        assert_eq!(
            frames,
            [PsampFrame {
                timestamp: TimeVal {
                    tv_sec: 1_700_000_000,
                    tv_usec: 250_000
                },
                orig_len: 6,
                data: vec![0xab; 6],
            }]
        );
    }

    #[test]
    fn the_low_bits_of_a_time_in_microseconds_are_ignored() {
        let mut receiver = PsampReceiver::new();
        receiver.receive(&template(), from(1000));
        // 4295 is just above 1 us, and 4096, what is left without the low bits, is below.
        let datagram = data(1_700_000_000, 4295, 8);
        let frames = receiver.receive(&datagram, from(1000)).frames;
        assert_eq!(frames[0].timestamp.tv_usec, 0);
    }

    #[test]
    fn an_unused_element_is_reported_once() {
        let mut receiver = PsampReceiver::new();
        receiver.receive(&template(), from(1000));
        let datagram = data(1_700_000_000, 0, 8);
        // selectionSequenceId (301) is the element of the template that -R does not read.
        assert_eq!(receiver.receive(&datagram, from(1000)).ignored, [(0, 301)]);
        assert!(receiver.receive(&datagram, from(1000)).ignored.is_empty());
    }

    #[test]
    fn a_lost_message_is_reported() {
        let mut receiver = PsampReceiver::new();
        receiver.receive(&template(), from(1000));
        // The Sequence Number counts the Data Records sent before the message.
        let mut datagram = data(1_700_000_000, 0, 8);
        for (sequence, gap) in [(0u32, false), (1, false), (3, true), (4, false)] {
            datagram[8..12].copy_from_slice(&sequence.to_be_bytes());
            let input = receiver.receive(&datagram, from(1000));
            assert_eq!(input.gap.is_some(), gap, "{sequence}: {:?}", input.gap);
        }
    }

    #[test]
    fn a_malformed_message_is_discarded() {
        let mut receiver = PsampReceiver::new();
        receiver.receive(&template(), from(1000));
        let good = data(1_700_000_000, 0, 8);
        for at in [2, 18] {
            let mut datagram = good.clone();
            datagram[at] = 0xff;
            let input = receiver.receive(&datagram, from(1000));
            assert!(input.frames.is_empty() && input.discarded.is_some());
        }
        assert!(receiver.receive(&[], from(1000)).discarded.is_some());
    }
}
