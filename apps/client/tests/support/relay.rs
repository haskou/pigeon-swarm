// SPDX-License-Identifier: AGPL-3.0-only
//! A relay in front of a node that carries a fixed number of connections and
//! drops every later one, so a test loses a send at a point it chooses while
//! everything it talks to stays real.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread::JoinHandle;

/// A relay on a free port of this computer. Dropping it closes the port.
pub struct Relay {
    address: String,
    port: SocketAddr,
    accepting: Option<JoinHandle<()>>,
}

impl Relay {
    /// A relay to the node at `node` that carries the first `carried`
    /// connections.
    pub fn to(node: &str, carried: usize) -> Self {
        let (target, peer_id) = parts(node);
        let listener = match TcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => listener,
            Err(error) => panic!("the relay has no port: {error}"),
        };
        let port = match listener.local_addr() {
            Ok(port) => port,
            Err(error) => panic!("the relay does not know its port: {error}"),
        };
        let accepting = std::thread::spawn(move || {
            for connection in listener.incoming().take(carried).flatten() {
                if carry(&connection, target).is_err() {
                    let _ = connection.shutdown(Shutdown::Both);
                }
            }
            // The listener is dropped here: the port refuses from now on.
        });
        Self {
            address: format!("/ip4/127.0.0.1/tcp/{}/p2p/{peer_id}", port.port()),
            port,
            accepting: Some(accepting),
        }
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
        // Connections of its own use up what is left to carry, so the thread
        // ends also when a test failed before it used them.
        while !accepting.is_finished() {
            let _ = TcpStream::connect(self.port);
        }
        let _ = accepting.join();
    }
}

/// The socket address and the peer id of `node`, `/ip4/<ip>/tcp/<port>/p2p/<id>`.
fn parts(node: &str) -> (SocketAddr, &str) {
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
/// on two threads that end with it.
fn carry(connection: &TcpStream, target: SocketAddr) -> io::Result<()> {
    let onward = TcpStream::connect(target)?;
    copy(connection.try_clone()?, onward.try_clone()?);
    copy(onward, connection.try_clone()?);
    Ok(())
}

/// Copies `from` to `to` until `from` ends, then closes `to` for writing.
fn copy(mut from: TcpStream, mut to: TcpStream) {
    std::thread::spawn(move || {
        let _ = io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
}
