// SPDX-License-Identifier: AGPL-3.0-only
//! A relay in front of a node that carries a fixed number of connections and
//! drops every later one, so a test loses a send at a point it chooses while
//! everything it talks to stays real. It counts what it carried, so a test
//! also sees whether a node was reached at this address.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;

/// A relay on a free port of this computer. Dropping it closes the port.
pub struct Relay {
    address: String,
    port: SocketAddr,
    accepting: Option<JoinHandle<()>>,
    carried: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
}

impl Relay {
    /// A relay to the node at `node` that carries the first `most`
    /// connections.
    pub fn to(node: &str, most: usize) -> Self {
        let (target, peer_id) = parts(node);
        let (listener, port) = free_port();
        let (carried, stopping) = (Arc::<AtomicUsize>::default(), Arc::<AtomicBool>::default());
        let accepting = std::thread::spawn({
            let (carried, stopping) = (Arc::clone(&carried), Arc::clone(&stopping));
            move || {
                for connection in listener.incoming().take(most).flatten() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    carried.fetch_add(1, Ordering::SeqCst);
                    if carry(&connection, target).is_err() {
                        close(&connection);
                    }
                }
                // The listener is dropped here: the port refuses from now on.
            }
        });
        Self {
            address: address_at(port, peer_id),
            port,
            accepting: Some(accepting),
            carried,
            stopping,
        }
    }

    /// How many connections it carried so far.
    pub fn carried(&self) -> usize {
        self.carried.load(Ordering::SeqCst)
    }

    /// The address of the node through the relay.
    pub fn address(&self) -> &str {
        &self.address
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let Some(accepting) = self.accepting.take() else {
            return;
        };
        self.stopping.store(true, Ordering::SeqCst);
        // A connection of its own wakes the thread, which then stops, also when
        // a test failed before it used what was left to carry.
        while !accepting.is_finished() {
            let _ = TcpStream::connect(self.port);
        }
        let _ = accepting.join();
    }
}

/// A listener on a free port of this computer, and the port.
pub(super) fn free_port() -> (TcpListener, SocketAddr) {
    let listener = match TcpListener::bind(("127.0.0.1", 0)) {
        Ok(listener) => listener,
        Err(error) => panic!("the relay has no port: {error}"),
    };
    match listener.local_addr() {
        Ok(port) => (listener, port),
        Err(error) => panic!("the relay does not know its port: {error}"),
    }
}

/// The address of the node with `peer_id` through the relay at `port`.
pub(super) fn address_at(port: SocketAddr, peer_id: &str) -> String {
    format!("/ip4/127.0.0.1/tcp/{}/p2p/{peer_id}", port.port())
}

/// Ends `connection` both ways.
pub(super) fn close(connection: &TcpStream) {
    let _ = connection.shutdown(Shutdown::Both);
}

/// The socket address and the peer id of `node`, `/ip4/<ip>/tcp/<port>/p2p/<id>`.
pub(super) fn parts(node: &str) -> (SocketAddr, &str) {
    let fields: Vec<&str> = node.split('/').collect();
    let ["", "ip4", ip, "tcp", port, "p2p", peer_id] = fields.as_slice() else {
        panic!("not an address the relay can carry: {node}");
    };
    match format!("{ip}:{port}").parse() {
        Ok(target) => (target, peer_id),
        Err(error) => panic!("not a socket address: {error}"),
    }
}

/// Copies the bytes of `connection` to a new connection to `target` and back,
/// on two threads that end with it. Gives the new connection.
pub(super) fn carry(connection: &TcpStream, target: SocketAddr) -> io::Result<TcpStream> {
    let onward = TcpStream::connect(target)?;
    copy(connection.try_clone()?, onward.try_clone()?);
    copy(onward.try_clone()?, connection.try_clone()?);
    Ok(onward)
}

/// Copies `from` to `to` until `from` ends, then closes `to` for writing.
fn copy(mut from: TcpStream, mut to: TcpStream) {
    std::thread::spawn(move || {
        let _ = io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
}
