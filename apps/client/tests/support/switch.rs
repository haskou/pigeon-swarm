// SPDX-License-Identifier: AGPL-3.0-only
//! A relay in front of a node that a test cuts and restores: while it is cut
//! the node does not answer at this address, and everything stays real.

use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use super::relay::{address_at, carry, close, free_port, parts};

/// What a [`Switch`] does with a connection.
#[derive(Default)]
struct Line {
    /// The connections it carries; `None` while it is cut.
    carried: Option<Vec<TcpStream>>,
    /// The switch is dropped: its thread ends.
    over: bool,
}

/// A relay on a free port of this computer that carries every connection until
/// it is cut, and again once it is restored. Dropping it closes the port.
pub struct Switch {
    address: String,
    port: SocketAddr,
    line: Arc<Mutex<Line>>,
    accepting: Option<JoinHandle<()>>,
}

impl Switch {
    /// A switch to the node at `node` that carries.
    pub fn to(node: &str) -> Self {
        let (target, peer_id) = parts(node);
        let (listener, port) = free_port();
        let line = Arc::new(Mutex::new(Line {
            carried: Some(Vec::new()),
            over: false,
        }));
        let held = Arc::clone(&line);
        let accepting = std::thread::spawn(move || {
            for connection in listener.incoming().flatten() {
                let mut line = held.lock().unwrap_or_else(PoisonError::into_inner);
                if line.over {
                    return;
                }
                let carried = line.carried.as_mut().is_some_and(|carried| {
                    carry(&connection, target).is_ok_and(|onward| {
                        carried.push(onward);
                        true
                    })
                });
                if !carried {
                    close(&connection);
                }
            }
        });
        Self {
            address: address_at(port, peer_id),
            port,
            line,
            accepting: Some(accepting),
        }
    }

    /// The address of the node through the switch.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// From now on no node answers here: every connection ends, and each new
    /// one is closed at once.
    pub fn cut(&self) {
        let carried = self.line().carried.take();
        carried.iter().flatten().for_each(close);
    }

    /// The node answers here again.
    pub fn restore(&self) {
        self.line().carried.get_or_insert_default();
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Switch {
    fn drop(&mut self) {
        self.cut();
        self.line().over = true;
        // One more connection lets the thread see it.
        let _ = TcpStream::connect(self.port);
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.join();
        }
    }
}
