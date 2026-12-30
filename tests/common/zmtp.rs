// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! A ZeroMQ SUB socket for the tests, written from the protocol (ZMTP 3.0, RFC 23) with the
//! standard library only.  It checks what the publisher puts on the wire without libzmq and
//! without the crate that the publisher uses.  It takes one publisher at a time.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

const MORE: u8 = 1;
const LONG: u8 = 2;
const COMMAND: u8 = 4;

pub type Message = Vec<Vec<u8>>;

pub struct Subscriber {
    port: u16,
    messages: mpsc::Receiver<Message>,
    subscribed: mpsc::Receiver<()>,
    stop: Arc<AtomicBool>,
    stream: Arc<Mutex<Option<TcpStream>>>,
    thread: Option<JoinHandle<()>>,
}

fn read_frame(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut flags = [0];
    stream.read_exact(&mut flags)?;
    let size = if flags[0] & LONG != 0 {
        let mut size = [0; 8];
        stream.read_exact(&mut size)?;
        u64::from_be_bytes(size)
    } else {
        let mut size = [0];
        stream.read_exact(&mut size)?;
        u64::from(size[0])
    };
    if size > 1 << 24 {
        return Err(io::Error::other("frame too long"));
    }
    let mut body = vec![0; size as usize];
    stream.read_exact(&mut body)?;
    Ok((flags[0], body))
}

/// A frame whose body is shorter than 256 octets.
fn write_frame(stream: &mut TcpStream, flags: u8, body: &[u8]) -> io::Result<()> {
    stream.write_all(&[flags, body.len() as u8])?;
    stream.write_all(body)
}

/// The greeting, the NULL handshake and the subscription to `topic`.
fn handshake(stream: &mut TcpStream, topic: &[u8]) -> io::Result<()> {
    let mut greeting = [0; 64];
    greeting[0] = 0xff;
    greeting[9] = 0x7f;
    greeting[10] = 3; // Version 3.0.
    greeting[12..16].copy_from_slice(b"NULL");
    stream.write_all(&greeting)?;
    let mut peer = [0; 64];
    stream.read_exact(&mut peer)?;
    if peer[0] != 0xff || peer[9] != 0x7f || peer[10] < 3 || &peer[12..17] != b"NULL\0" {
        return Err(io::Error::other("not a ZMTP 3 greeting"));
    }
    write_frame(
        stream,
        COMMAND,
        b"\x05READY\x0bSocket-Type\x00\x00\x00\x03SUB",
    )?;
    let (flags, body) = read_frame(stream)?;
    if flags & COMMAND == 0 || !body.starts_with(b"\x05READY") {
        return Err(io::Error::other("no READY command"));
    }
    // In ZMTP 3.0 a subscription is a message: the octet 1 and the topic.
    write_frame(stream, 0, &[&[1], topic].concat())
}

/// Passes on the messages of one connection until it ends.
fn serve(stream: &mut TcpStream, messages: &mpsc::Sender<Message>) -> io::Result<()> {
    let mut message = Vec::new();
    loop {
        let (flags, body) = read_frame(stream)?;
        if flags & COMMAND != 0 {
            continue;
        }
        message.push(body);
        if flags & MORE == 0 && messages.send(std::mem::take(&mut message)).is_err() {
            return Ok(());
        }
    }
}

impl Subscriber {
    /// Listens on `port` of the loopback address (0: any port) for a publisher.
    pub fn bind(port: u16, topic: &'static [u8]) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind the subscriber");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (message_sender, messages) = mpsc::channel();
        let (subscribed_sender, subscribed) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stream = Arc::new(Mutex::new(None));
        let (stopped, current) = (Arc::clone(&stop), Arc::clone(&stream));
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                let Ok((mut peer, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                peer.set_nonblocking(false).unwrap();
                *current.lock().unwrap() = peer.try_clone().ok();
                if stopped.load(Ordering::SeqCst) {
                    return;
                }
                let result = handshake(&mut peer, topic).and_then(|()| {
                    let _ = subscribed_sender.send(());
                    serve(&mut peer, &message_sender)
                });
                if let Err(e) = result {
                    eprintln!("zmtp subscriber: {e}");
                }
            }
        });
        Subscriber {
            port,
            messages,
            subscribed,
            stop,
            stream,
            thread: Some(thread),
        }
    }

    #[allow(dead_code)] // Not every test program uses it.
    pub fn port(&self) -> u16 {
        self.port
    }

    #[allow(dead_code)] // Not every test program uses it.
    pub fn endpoint(&self) -> String {
        format!("tcp://127.0.0.1:{}", self.port)
    }

    /// Waits until a publisher has connected and the subscription has been sent to it, and a
    /// moment more for the publisher to take it up.
    pub fn wait_subscribed(&self) -> bool {
        let subscribed = self.subscribed.recv_timeout(Duration::from_secs(5)).is_ok();
        std::thread::sleep(Duration::from_millis(100));
        subscribed
    }

    pub fn recv(&self, timeout: Duration) -> Option<Message> {
        self.messages.recv_timeout(timeout).ok()
    }
}

impl Drop for Subscriber {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(stream) = self.stream.lock().unwrap().as_ref() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
