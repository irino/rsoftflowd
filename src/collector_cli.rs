// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The flow collector as a program: `rsoftflowd_collector` and `rsoftflowd --collector`.  It
//! prints the NetFlow v1, v5, v9 and IPFIX flows that arrive on a UDP port, as CSV or with `-t`
//! as the text lines of `collector.pl`.  See `crate::collector` for the decoder.
//!
//! Original: `softflowd_collector.c` (`collector_main()`).
use crate::collector::{
    COLLECTOR_CSV_HEADER, CollectorDecoder, SequenceTracker, csv_row, datagram_to_text,
    text_timestamp,
};
use clap::Parser;
use socket2::{Domain, Socket, Type};
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The command line.
#[derive(Parser, Debug)]
#[command(
    name = "rsoftflowd_collector",
    about = "Print NetFlow v1, v5, v9 and IPFIX flows received on a UDP port (CSV with the column \
             names of nfdump; with -t the lines of collector.pl)."
)]
struct Args {
    /// UDP port to listen on
    #[arg(short = 'p', long, default_value_t = 4739)]
    port: u16,
    /// Address to listen on (default: 127.0.0.1, or ::1 with -6)
    #[arg(short = 'b', long)]
    bind: Option<String>,
    /// Listen on IPv4 (the default)
    #[arg(short = '4', long)]
    ipv4: bool,
    /// Listen on IPv6
    #[arg(short = '6', long)]
    ipv6: bool,
    /// Print the text lines of collector.pl instead of CSV (errors go to standard error)
    #[arg(short = 't', long)]
    text: bool,
    /// Report gaps in the sequence numbers to standard error
    #[arg(long)]
    log_sequence_gaps: bool,
}

/// Opens the UDP socket: the receive buffer is large, and a read wakes up twice a second, to see
/// that a signal has asked to stop.
///
/// Original: the socket part of `main()`.
fn open_socket(host: &str, port: u16) -> Result<UdpSocket, String> {
    let want_v6 = host.contains(':');
    let addr: SocketAddr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("{host}: {e}"))?
        .find(|a| a.is_ipv6() == want_v6)
        .ok_or_else(|| format!("{host}: no address"))?;
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)
        .map_err(|e| format!("socket: {e}"))?;
    let _ = socket.set_recv_buffer_size(4 << 20);
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|e| format!("socket: {e}"))?;
    socket
        .bind(&addr.into())
        .map_err(|e| format!("bind {host} port {port}: {e}"))?;
    Ok(socket.into())
}

/// Runs the collector with its own command line, whose first item is the program name.
///
/// Original: `collector_main()`.
pub fn run(argv: impl IntoIterator<Item = std::ffi::OsString>) {
    let args = Args::parse_from(argv);
    if args.ipv4 && args.ipv6 {
        eprintln!("rsoftflowd_collector: The -4 and -6 are mutually exclusive");
        std::process::exit(2);
    }
    let host = args
        .bind
        .clone()
        .unwrap_or_else(|| if args.ipv6 { "::1" } else { "127.0.0.1" }.to_string());
    let socket = match open_socket(&host, args.port) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rsoftflowd_collector: {e}");
            std::process::exit(1);
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        if let Err(e) = signal_hook::flag::register(sig, Arc::clone(&stop)) {
            eprintln!("rsoftflowd_collector: signal: {e}");
            std::process::exit(1);
        }
    }

    let mut decoder = CollectorDecoder::new();
    let mut sequences = SequenceTracker::default();
    let mut buf = vec![0u8; 65535];
    let (stdout, stderr) = (std::io::stdout(), std::io::stderr());
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    if !args.text
        && writeln!(out, "{COLLECTOR_CSV_HEADER}")
            .and_then(|()| out.flush())
            .is_err()
    {
        std::process::exit(1);
    }
    while !stop.load(Ordering::Relaxed) {
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                eprintln!("rsoftflowd_collector: recvfrom: {e}");
                std::process::exit(1);
            }
        };
        let exporter = from.ip().to_string();
        let data = &buf[..n];
        decoder.set_source_port(from.port());
        let result = if args.text {
            let text = datagram_to_text(&mut decoder, data, &exporter, &text_timestamp);
            text.err
                .iter()
                .try_for_each(|l| writeln!(err, "{l}"))
                .and_then(|()| text.out.iter().try_for_each(|l| writeln!(out, "{l}")))
        } else {
            let flows = decoder.feed(data, &exporter);
            if decoder.dropped_biflows() > 0 {
                let _ = writeln!(
                    err,
                    "{} {} Biflow records without a source or destination element are dropped",
                    text_timestamp(),
                    decoder.dropped_biflows()
                );
            }
            // Say why a datagram was discarded (RFC 7011 section 9.1).
            if decoder.header().is_none() {
                for note in decoder.notes() {
                    // A closed standard error only loses the report.
                    let _ = writeln!(err, "{} {note}", text_timestamp());
                }
            }
            flows
                .iter()
                .try_for_each(|f| writeln!(out, "{}", csv_row(f)))
        };
        if args.log_sequence_gaps
            && let Some(gap) = sequences.check(&decoder, data, from)
        {
            // A closed standard error only loses the report.
            let _ = writeln!(err, "{} {gap}", text_timestamp());
        }
        if result.and_then(|()| out.flush()).is_err() {
            std::process::exit(1);
        }
    }
}
