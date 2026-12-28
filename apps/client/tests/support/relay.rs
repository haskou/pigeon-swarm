// SPDX-License-Identifier: AGPL-3.0-only
//! A relay in front of a node that carries a fixed number of connections and
//! drops every later one, so a test loses a send at a point it chooses while
//! everything it talks to stays real. It counts what it carried, so a test
//! also sees whether a node was reached at this address, and a [`Tap`] hears
//! each connection and the bytes it carries.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Hears what a relay carries. The connections are numbered from 1.
pub trait Tap: Send + Sync {
    /// The relay began to carry the connection `number`.
    fn opened(&self, number: usize);

    /// The connection `number` carried `bytes`, to the node when `onward`, else
    /// back from it.
    fn carried(&self, number: usize, onward: bool, bytes: &[u8]);

    /// The connection `number` ended both ways.
    fn closed(&self, number: usize);
}

/// One connection a [`Tap`] hears. It is closed when its last holder is
/// dropped.
struct Heard {
    tap: Arc<dyn Tap>,
    number: usize,
}

impl Heard {
    fn new(tap: &Arc<dyn Tap>, number: usize) -> Arc<Self> {
        tap.opened(number);
        Arc::new(Self {
            tap: Arc::clone(tap),
            number,
        })
    }
}

impl Drop for Heard {
    fn drop(&mut self) {
        self.tap.closed(self.number);
    }
}

/// One way of a connection: what is written goes to the socket and then to the
/// tap.
struct Way {
    to: TcpStream,
    heard: Option<Arc<Heard>>,
    onward: bool,
}

impl Write for Way {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.to.write(bytes)?;
        if let Some(heard) = &self.heard {
            let carried = bytes.get(..written).unwrap_or(bytes);
            heard.tap.carried(heard.number, self.onward, carried);
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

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
        Self::heard_by(node, most, None)
    }

    /// As [`Relay::to`], and `tap` hears what it carries.
    pub fn heard_by(node: &str, most: usize, tap: Option<Arc<dyn Tap>>) -> Self {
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
                    let number = carried.fetch_add(1, Ordering::SeqCst) + 1;
                    let heard = tap.as_ref().map(|tap| Heard::new(tap, number));
                    if carry_heard(&connection, target, heard).is_err() {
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

/// A new connection to `target` for the bytes of `connection`. On both, each
/// small frame goes out at once: held back, it waits 40 ms for the answer to the
/// one before.
fn onward_to(target: SocketAddr, connection: &TcpStream) -> io::Result<TcpStream> {
    let onward = TcpStream::connect(target)?;
    connection.set_nodelay(true)?;
    onward.set_nodelay(true)?;
    Ok(onward)
}

/// Copies the bytes of `connection` to a new connection to `target` and back, on
/// threads that end with it. What the node sends arrives as much later as `delay`
/// says at that moment. Gives the new connection.
pub(super) fn carry_late(
    connection: &TcpStream,
    target: SocketAddr,
    delay: &Arc<Mutex<Duration>>,
) -> io::Result<TcpStream> {
    let onward = onward_to(target, connection)?;
    let to_node = Way {
        to: onward.try_clone()?,
        heard: None,
        onward: true,
    };
    copy(connection.try_clone()?, to_node);
    copy_late(
        onward.try_clone()?,
        connection.try_clone()?,
        Arc::clone(delay),
    );
    Ok(onward)
}

/// Copies the bytes of `connection` to a new connection to `target` and back, on
/// two threads that end with it. The tap of `heard` hears both ways. Gives the
/// new connection.
fn carry_heard(
    connection: &TcpStream,
    target: SocketAddr,
    heard: Option<Arc<Heard>>,
) -> io::Result<TcpStream> {
    let onward = onward_to(target, connection)?;
    let to_node = Way {
        to: onward.try_clone()?,
        heard: heard.clone(),
        onward: true,
    };
    let back = Way {
        to: connection.try_clone()?,
        heard,
        onward: false,
    };
    copy(connection.try_clone()?, to_node);
    copy(onward.try_clone()?, back);
    Ok(onward)
}

/// Copies `from` to `way` until `from` ends, then closes `way` for writing.
fn copy(mut from: TcpStream, mut way: Way) {
    std::thread::spawn(move || {
        let _ = io::copy(&mut from, &mut way);
        let _ = way.to.shutdown(Shutdown::Write);
    });
}

/// Copies `from` to `to` until `from` ends, then closes `to` for writing. Each
/// piece arrives `delay` after it was sent. The pieces on their way do not wait
/// for each other, so an answer in many pieces is as late as one in a single one.
fn copy_late(mut from: TcpStream, mut to: TcpStream, delay: Arc<Mutex<Duration>>) {
    let (sent, on_the_way) = mpsc::channel::<(Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        for (arrival, piece) in on_the_way {
            std::thread::sleep(arrival.saturating_duration_since(Instant::now()));
            if to.write_all(&piece).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Write);
    });
    std::thread::spawn(move || {
        let mut buffer = [0; 8192];
        while let Ok(read @ 1..) = from.read(&mut buffer) {
            let late = *delay.lock().unwrap_or_else(PoisonError::into_inner);
            let piece = buffer.iter().take(read).copied().collect();
            if sent.send((Instant::now() + late, piece)).is_err() {
                break;
            }
        }
    });
}
