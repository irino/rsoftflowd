// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! A ZeroMQ PUB socket for the ntopng export, on the pure Rust crate `zeromq`.
//!
//! The crate is asynchronous, so a thread of its own runs the socket.  As libzmq does, the
//! thread connects in the background, connects again when the peer goes away, and lets the
//! last messages out when the publisher is dropped.

use futures_util::StreamExt;
use std::io;
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::mpsc;
use zeromq::{Endpoint, PubSocket, Socket, SocketEvent, SocketSend, ZmqMessage};

/// The messages that wait for the thread, at most.
const QUEUE_MESSAGES: usize = 1000;
/// The time for the tasks of the socket to write what is queued, before it is closed.  The
/// crate has no flush, so this is no guarantee.
const LINGER: Duration = Duration::from_millis(300);
/// The time before a failed connection is tried again.
const RETRY: Duration = Duration::from_secs(1);

/// A message of two frames: the header, then the payload.
type Frames = (Vec<u8>, Vec<u8>);

pub struct ZmqPublisher {
    sender: Option<mpsc::Sender<Frames>>,
    thread: Option<JoinHandle<()>>,
}

impl ZmqPublisher {
    /// Starts the thread that connects to `endpoint` (`tcp://host:port`).  The peer need not
    /// be there yet.
    pub fn connect(endpoint: &str) -> io::Result<Self> {
        endpoint
            .parse::<Endpoint>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (sender, receiver) = mpsc::channel(QUEUE_MESSAGES);
        let endpoint = endpoint.to_string();
        let thread = std::thread::Builder::new()
            .name("zmq-pub".to_string())
            .spawn(move || runtime.block_on(run(endpoint, receiver)))?;
        Ok(ZmqPublisher {
            sender: Some(sender),
            thread: Some(thread),
        })
    }

    /// Hands a message of two frames to the thread.  It is dropped without a subscriber.
    pub fn send(&self, header: Vec<u8>, payload: Vec<u8>) -> io::Result<()> {
        self.sender
            .as_ref()
            .and_then(|s| s.blocking_send((header, payload)).ok())
            .ok_or_else(|| io::Error::other("the ZeroMQ thread has ended"))
    }
}

impl Drop for ZmqPublisher {
    fn drop(&mut self) {
        // The end of the channel tells the thread to finish.
        self.sender = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Connects, sends what arrives, and connects again, until the channel is closed.
async fn run(endpoint: String, mut receiver: mpsc::Receiver<Frames>) {
    loop {
        let mut socket = PubSocket::new();
        let mut events = socket.monitor();
        let connected = {
            let connect = socket.connect(&endpoint);
            tokio::pin!(connect);
            loop {
                tokio::select! {
                    result = &mut connect => break result,
                    // As a PUB socket without a subscriber: the message is dropped.
                    message = receiver.recv() => if message.is_none() {
                        return;
                    },
                }
            }
        };
        if let Err(e) = connected {
            log::warn!("ntopng: connect to {endpoint} failed: {e}");
            tokio::time::sleep(RETRY).await;
            if receiver.is_closed() {
                return;
            }
            continue;
        }
        loop {
            tokio::select! {
                message = receiver.recv() => match message {
                    Some((header, payload)) => {
                        let mut message = ZmqMessage::from(header);
                        message.push_back(payload.into());
                        if let Err(e) = socket.send(message).await {
                            log::warn!("ntopng: zmq send failed: {e}");
                        }
                        // Lets the tasks of the socket write it.
                        tokio::task::yield_now().await;
                    }
                    None => {
                        tokio::time::sleep(LINGER).await;
                        return;
                    }
                },
                event = events.next() => {
                    if matches!(event, Some(SocketEvent::Disconnected(_)) | None) {
                        log::warn!("ntopng: {endpoint} disconnected, connecting again");
                        break;
                    }
                }
            }
        }
    }
}

/// The subscriber of the tests, which the integration tests use too.
#[cfg(test)]
#[path = "../../tests/common/zmtp.rs"]
mod zmtp;

#[cfg(test)]
mod tests {
    use super::ZmqPublisher;
    use super::zmtp::Subscriber;
    use std::time::Duration;

    fn receives(publisher: &ZmqPublisher, receiver: &Subscriber) {
        assert!(receiver.wait_subscribed(), "no connection");
        for _ in 0..50 {
            publisher.send(b"flow".to_vec(), b"data".to_vec()).unwrap();
            if let Some(parts) = receiver.recv(Duration::from_millis(200)) {
                assert_eq!(parts, [b"flow".to_vec(), b"data".to_vec()]);
                return;
            }
        }
        panic!("nothing received");
    }

    #[test]
    fn it_connects_late_and_again_after_the_peer_went_away() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // Nobody listens yet.
        let publisher = ZmqPublisher::connect(&format!("tcp://127.0.0.1:{port}")).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        for _ in 0..2 {
            receives(&publisher, &Subscriber::bind(port, b"flow"));
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    #[test]
    fn a_long_message_arrives_whole() {
        let receiver = Subscriber::bind(0, b"flow");
        let publisher = ZmqPublisher::connect(&receiver.endpoint()).unwrap();
        receives(&publisher, &receiver);
        publisher.send(b"flow".to_vec(), vec![7; 70_000]).unwrap();
        loop {
            let parts = receiver.recv(Duration::from_secs(5)).expect("no message");
            if parts[1] != b"data" {
                assert_eq!(parts[1], vec![7; 70_000]);
                break;
            }
        }
    }

    #[test]
    fn dropping_it_does_not_wait_for_a_peer() {
        let publisher = ZmqPublisher::connect("tcp://127.0.0.1:1").unwrap();
        publisher.send(b"flow".to_vec(), b"data".to_vec()).unwrap();
        drop(publisher);
    }
}
