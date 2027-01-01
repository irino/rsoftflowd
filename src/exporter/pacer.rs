// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! `rateLimit` of a destination (RFC 6728; RFC 5476 section 6.3): a token bucket.
//!
//! The messages are queued and a thread sends them.  Tokens are added every millisecond.  The
//! bucket holds 10 ms of the rate, or one message when that is more, so that no long burst is
//! sent after a pause.  The queue holds one second of the rate.

use crate::exporter::ExportSocket;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How often the tokens are added while a message waits for them.
const GRANULARITY: Duration = Duration::from_millis(1);

/// The bucket holds the bytes of this part of a second (10 ms).
const BUCKET_PARTS_PER_SECOND: f64 = 100.0;

#[derive(Default)]
struct Queue {
    messages: VecDeque<Vec<u8>>,
    bytes: usize,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
}

/// A socket whose messages are sent at no more than its rate.
pub struct Pacer {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    /// The bytes that may wait: one second of the rate.
    limit: usize,
    /// Wait for room instead of dropping: for a capture file, which can wait.
    block: bool,
}

/// Whether the message has a Template or Options Template Set first.  Without it the Collector
/// cannot read the data, so that it is not dropped.
fn has_template(message: &[u8]) -> bool {
    let half = |at: usize| {
        message
            .get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    match half(0) {
        Some(10) => matches!(half(16), Some(2 | 3)),
        Some(9) => matches!(half(20), Some(0 | 1)),
        _ => false,
    }
}

impl Pacer {
    /// `rate` is in bytes per second and not 0.  The thread starts here, so this is called
    /// after the daemonization.
    pub fn new(socket: ExportSocket, rate: u32, block: bool) -> Self {
        let shared = Arc::new(Shared::default());
        let of_thread = shared.clone();
        let thread = thread::spawn(move || run(&socket, f64::from(rate), &of_thread));
        Pacer {
            shared,
            thread: Some(thread),
            limit: rate as usize,
            block,
        }
    }

    /// Queues the message.  When the queue is full the message is dropped and the error is
    /// `WouldBlock`.  A message is always taken by an empty queue.
    pub fn send(&self, message: &[u8]) -> std::io::Result<usize> {
        let mut queue = self.shared.queue.lock().unwrap();
        while !queue.messages.is_empty()
            && queue.bytes + message.len() > self.limit
            && !has_template(message)
        {
            if !self.block {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "dropped by rateLimit",
                ));
            }
            queue = self.shared.changed.wait(queue).unwrap();
        }
        queue.bytes += message.len();
        queue.messages.push_back(message.to_vec());
        self.shared.changed.notify_all();
        Ok(message.len())
    }
}

/// The queued messages are sent, at the rate, before the socket is closed.
impl Drop for Pacer {
    fn drop(&mut self) {
        self.shared.queue.lock().unwrap().closed = true;
        self.shared.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run(socket: &ExportSocket, rate: f64, shared: &Shared) {
    let mut tokens = rate / BUCKET_PARTS_PER_SECOND;
    let mut filled = Instant::now();
    let mut failed = false;
    loop {
        let message = {
            let mut queue = shared.queue.lock().unwrap();
            loop {
                if let Some(message) = queue.messages.pop_front() {
                    break message;
                }
                if queue.closed {
                    return;
                }
                queue = shared.changed.wait(queue).unwrap();
            }
        };
        let length = message.len() as f64;
        let capacity = (rate / BUCKET_PARTS_PER_SECOND).max(length);
        loop {
            let now = Instant::now();
            tokens = (tokens + (now - filled).as_secs_f64() * rate).min(capacity);
            filled = now;
            if tokens >= length {
                break;
            }
            thread::sleep(GRANULARITY);
        }
        tokens -= length;
        if let Err(e) = socket.send(&message)
            && !failed
        {
            log::warn!("Failed to send a rate limited message: {e}");
            failed = true;
        }
        // The message counts as waiting until it has been sent.
        shared.queue.lock().unwrap().bytes -= message.len();
        shared.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn pair() -> (ExportSocket, UdpSocket) {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        (ExportSocket::Udp(sender), receiver)
    }

    fn received(socket: &UdpSocket) -> usize {
        let mut buf = [0u8; 2048];
        std::iter::from_fn(|| socket.recv(&mut buf).ok()).count()
    }

    #[test]
    fn the_messages_are_spread_over_the_time_of_the_rate() {
        let (socket, receiver) = pair();
        let started = Instant::now();
        let pacer = Pacer::new(socket, 100_000, true);
        // 30000 octets at 100000 octets a second, of which the full bucket gives 1000.
        for _ in 0..30 {
            pacer.send(&[0u8; 1000]).unwrap();
        }
        drop(pacer);
        assert!(started.elapsed() >= Duration::from_millis(280));
        assert_eq!(received(&receiver), 30);
    }

    #[test]
    fn a_full_queue_drops_data_but_not_templates() {
        let (socket, receiver) = pair();
        let pacer = Pacer::new(socket, 10_000, false);
        let accepted = (0..20).filter(|_| pacer.send(&[0u8; 1000]).is_ok()).count();
        // One second of the rate, and the message that the thread may already have taken.
        assert!((10..=11).contains(&accepted), "{accepted}");
        let mut template = [0u8; 20];
        template[1] = 10;
        template[17] = 2;
        pacer.send(&template).unwrap();
        drop(pacer);
        assert_eq!(received(&receiver), accepted + 1);
    }
}
