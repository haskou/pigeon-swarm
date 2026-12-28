// SPDX-License-Identifier: AGPL-3.0-only
//! A relay in front of a node that a test cuts, silences, slows down and
//! restores: while it does not carry, the node does not answer at this address,
//! and everything stays real.

use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use super::relay::{address_at, carry_late, close, free_port, parts};

/// What a [`Switch`] does with a connection.
#[derive(Default)]
struct Line {
    /// The connections it carries; `None` while it is cut or silent.
    carried: Option<Vec<TcpStream>>,
    /// The connections it took and says nothing on; `None` while it is not
    /// silent.
    silent: Option<Vec<TcpStream>>,
    /// How many new connections it still carries before it says nothing on the
    /// later ones; `None` while it has no such limit.
    carries: Option<usize>,
    /// The connections it said nothing on because of that limit.
    held: Vec<TcpStream>,
    /// How many connections it closed at once.
    refused: usize,
    /// The switch is dropped: its thread ends.
    over: bool,
}

/// A relay on a free port of this computer that carries every connection until
/// it is cut, and again once it is restored. Dropping it closes the port.
pub struct Switch {
    address: String,
    port: SocketAddr,
    line: Arc<Mutex<Line>>,
    /// How much later the bytes that the node sends arrive.
    delay: Arc<Mutex<Duration>>,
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
            carries: None,
            held: Vec::new(),
            refused: 0,
            over: false,
        }));
        let delay = Arc::<Mutex<Duration>>::default();
        let (held, late) = (Arc::clone(&line), Arc::clone(&delay));
        let accepting = std::thread::spawn(move || {
            for connection in listener.incoming().flatten() {
                let mut line = held.lock().unwrap_or_else(PoisonError::into_inner);
                if line.over {
                    return;
                }
                match line.carries {
                    Some(0) => {
                        line.held.push(connection);
                        continue;
                    }
                    Some(more) => line.carries = Some(more - 1),
                    None => {}
                }
                let carried = line.carried.as_mut().is_some_and(|carried| {
                    carry_late(&connection, target, &late).is_ok_and(|onward| {
                        carried.push(onward);
                        true
                    })
                });
                if carried {
                    continue;
                }
                if let Some(silent) = line.silent.as_mut() {
                    silent.push(connection);
                } else {
                    line.refused += 1;
                    close(&connection);
                }
            }
        });
        Self {
            address: address_at(port, peer_id),
            port,
            line,
            delay,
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

    /// Every connection it carries goes on. It carries `more` new ones, and
    /// takes each later one and says nothing on it.
    pub fn silence_after(&self, more: usize) {
        self.line().carries = Some(more);
    }

    /// Each new connection is carried again. One that was taken without an
    /// answer stays without one.
    pub fn answer_new(&self) {
        self.line().carries = None;
    }

    /// Ends every connection that it carries; new ones are taken as before.
    pub fn hang_up(&self) {
        let mut line = self.line();
        line.carried
            .iter_mut()
            .flat_map(std::mem::take)
            .for_each(|connection| close(&connection));
    }

    /// How many connections it took without an answer because of
    /// [`Switch::silence_after`].
    pub fn held(&self) -> usize {
        self.line().held.len()
    }

    /// Each byte that the node sends from now on arrives `delay` later. The node
    /// ends a handshake that takes over 5 seconds, so a longer delay than about
    /// 1.5 seconds lets no connection through.
    pub fn slow_down(&self, delay: Duration) {
        *self.delay.lock().unwrap_or_else(PoisonError::into_inner) = delay;
    }

    /// How many connections it closed at once so far, while it was cut.
    pub fn refused(&self) -> usize {
        self.line().refused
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
