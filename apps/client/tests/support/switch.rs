// SPDX-License-Identifier: AGPL-3.0-only
//! A relay in front of a node that a test cuts, silences and restores: while
//! it does not carry, the node does not answer at this address, and everything
//! stays real.

use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use super::relay::{address_at, carry, close, free_port, parts};

/// What a [`Switch`] does with a connection.
#[derive(Default)]
struct Line {
    /// The connections it carries; `None` while it is cut or silent.
    carried: Option<Vec<TcpStream>>,
    /// The connections it took and says nothing on; `None` while it is not
    /// silent.
    silent: Option<Vec<TcpStream>>,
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
            silent: None,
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
                if carried {
                    continue;
                }
                match line.silent.as_mut() {
                    Some(silent) => silent.push(connection),
                    None => close(&connection),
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
        self.end_all();
    }

    /// From now on a node that says nothing answers here: every connection
    /// ends, and each new one is taken and left without an answer.
    pub fn silence(&self) {
        self.end_all();
        self.line().silent = Some(Vec::new());
    }

    /// The node answers here again.
    pub fn restore(&self) {
        let mut line = self.line();
        line.silent.take().iter().flatten().for_each(close);
        line.carried.get_or_insert_default();
    }

    /// Ends every connection, and carries none from now on.
    fn end_all(&self) {
        let mut line = self.line();
        line.carried.take().iter().flatten().for_each(close);
        line.silent.take().iter().flatten().for_each(close);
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
