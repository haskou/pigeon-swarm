// SPDX-License-Identifier: AGPL-3.0-only
//! A TCP relay in front of one node: the traffic between the devices and the
//! node, in both directions, as the bytes that cross the loopback address. The
//! devices dial the relay, which dials the node, so the libp2p handshake runs
//! end to end through it and the relay sees only what a wire tap would: the
//! encrypted stream. The canary scan reads these bytes (the place "traffic" of
//! spec section 7.3).
//!
//! The relay uses blocking sockets and one thread per direction of a
//! connection, so it needs no feature of the async runtime.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    io::{Read as _, Write as _},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};

/// The bytes read per call.
const CHUNK: usize = 16 * 1024;

/// A relay in front of a node: its address, every byte that crossed it, and the number of its open
/// connections.
pub struct Relay {
    address: String,
    loopback: String,
    captured: Arc<Mutex<Vec<u8>>>,
    stopped: Arc<AtomicBool>,
    open: Arc<AtomicUsize>,
}

/// One connection through the relay, counted until both of its directions ended.
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn new(open: &Arc<AtomicUsize>) -> Arc<Self> {
        open.fetch_add(1, Ordering::SeqCst);
        Arc::new(Self(Arc::clone(open)))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Relay {
    /// A relay in front of the node at `node_address`
    /// (`/ip4/127.0.0.1/tcp/<port>/p2p/<peer-id>`).
    pub fn in_front_of(node_address: &str) -> Self {
        let (prefix, rest) = node_address
            .split_once("/tcp/")
            .expect("a loopback tcp address");
        let (port, peer) = rest.split_once('/').expect("an address with a peer id");
        let upstream = format!("127.0.0.1:{port}");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let own_port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let open = Arc::new(AtomicUsize::new(0));
        let (log, flag, count) = (
            Arc::clone(&captured),
            Arc::clone(&stopped),
            Arc::clone(&open),
        );
        thread::spawn(move || accept_loop(&listener, &upstream, &log, &flag, &count));
        Self {
            address: format!("{prefix}/tcp/{own_port}/{peer}"),
            loopback: format!("127.0.0.1:{own_port}"),
            captured,
            stopped,
            open,
        }
    }

    /// The address the devices dial.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Every byte that crossed the relay so far, both directions.
    pub fn captured(&self) -> Vec<u8> {
        self.captured.lock().unwrap().clone()
    }

    /// How many connections through the relay are open now.
    pub fn open_connections(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Wakes the accept call so that the thread sees the flag.
        let _ = TcpStream::connect(&self.loopback);
    }
}

fn accept_loop(
    listener: &TcpListener,
    upstream: &str,
    captured: &Arc<Mutex<Vec<u8>>>,
    stopped: &AtomicBool,
    open: &Arc<AtomicUsize>,
) {
    while let Ok((client, _)) = listener.accept() {
        if stopped.load(Ordering::SeqCst) {
            break;
        }
        let Ok(node) = TcpStream::connect(upstream) else {
            continue;
        };
        // Small writes of the handshake go out at once: with Nagle's delay and the delayed
        // acknowledgement of the peer every small frame waits 40 ms, as the libp2p sockets of
        // the node and the devices (`nodelay`) do not.
        let _ = client.set_nodelay(true);
        let _ = node.set_nodelay(true);
        let (Ok(client_other), Ok(node_other)) = (client.try_clone(), node.try_clone()) else {
            continue;
        };
        let one = Counted::new(open);
        for (from, to) in [(client, node_other), (node, client_other)] {
            let (log, counted) = (Arc::clone(captured), Arc::clone(&one));
            thread::spawn(move || {
                copy_capturing(from, to, &log);
                drop(counted);
            });
        }
    }
}

fn copy_capturing(mut from: TcpStream, mut to: TcpStream, captured: &Mutex<Vec<u8>>) {
    let mut buffer = vec![0_u8; CHUNK];
    while let Ok(read) = from.read(&mut buffer) {
        if read == 0 {
            break;
        }
        captured.lock().unwrap().extend_from_slice(&buffer[..read]);
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
}
