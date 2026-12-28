// SPDX-License-Identifier: AGPL-3.0-only
//! Nodes that say nothing, for the tests that a quit, a lock and a way back
//! wait for none of them.
//!
//! Every silence ends when the test lets it go, also after a failed assertion:
//! a backend that still waits for its node then ends too, and the test fails in
//! place of standing still.

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_sdk::{
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, ViaClient},
};
use tokio::sync::watch;

use super::directory::{MemoryDirectories, MemoryDirectory};

/// What a step that waits for no node may take.
pub const NO_WAIT: Duration = Duration::from_secs(5);

/// How long the start of a call may take: a key is derived before some of them.
const STARTS: Duration = Duration::from_secs(120);

/// Holds a silence. Clones are the same gate; it opens once, for good.
#[derive(Clone)]
pub struct Gate {
    open: watch::Sender<bool>,
    /// The same for a thread that no runtime can wake.
    shut: Arc<(Mutex<bool>, Condvar)>,
}

impl Gate {
    fn new() -> Self {
        Self {
            open: watch::Sender::new(false),
            shut: Arc::new((Mutex::new(true), Condvar::new())),
        }
    }

    /// Lets go whatever waits.
    pub fn open(&self) {
        self.open.send_replace(true);
        let (shut, changed) = &*self.shut;
        *shut.lock().unwrap_or_else(PoisonError::into_inner) = false;
        changed.notify_all();
    }

    async fn opened(&self) {
        // The sender lives in `self`, so the wait ends only when the gate opens.
        let _ = self.open.subscribe().wait_for(|open| *open).await;
        // A call that was cut before the gate opened hears it here: it never goes on
        // because both came at the same time.
        tokio::task::yield_now().await;
    }

    fn stand(&self) {
        let (shut, changed) = &*self.shut;
        let held = shut.lock().unwrap_or_else(PoisonError::into_inner);
        drop(
            changed
                .wait_while(held, |shut| *shut)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

/// Where a node of [`SilentDirectories`] says nothing any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Silent {
    /// Nowhere: it answers.
    Never,
    /// The dial has no end.
    AtTheDial,
    /// The request with this number, from 1, of a connection is taken and its
    /// answer does not come.
    AtTheAnswer(usize),
    /// The dial fails at once and leaves the lookup of its name behind.
    LookupLeftBehind,
    /// The dial waits for the lookup of its name.
    AtTheLookup,
}

/// The directory in memory behind a silence. Once the gate opens it answers as
/// the directory does.
#[derive(Clone)]
pub struct SilentDirectories {
    directories: MemoryDirectories,
    silent: Arc<Mutex<Silent>>,
    gate: Gate,
    reached: Sender<()>,
    looked_up: Arc<AtomicBool>,
}

/// What the test holds of a [`SilentDirectories`].
pub struct Held {
    /// Ends the silence.
    pub gate: Gate,
    /// Has a message once the silence was reached.
    pub reached: Receiver<()>,
    /// `true` once a lookup came to its end.
    pub looked_up: Arc<AtomicBool>,
    silent: Arc<Mutex<Silent>>,
}

impl Held {
    /// From the next connection on the nodes are silent at `silent`.
    pub fn now(&self, silent: Silent) {
        *self.silent.lock().unwrap_or_else(PoisonError::into_inner) = silent;
    }
}

impl SilentDirectories {
    /// `directories` behind the silence `silent`.
    pub fn new(directories: MemoryDirectories, silent: Silent) -> (Self, Held) {
        let (reached, says) = mpsc::channel();
        let (gate, looked_up) = (Gate::new(), Arc::<AtomicBool>::default());
        let silent = Arc::new(Mutex::new(silent));
        let held = Held {
            gate: gate.clone(),
            reached: says,
            looked_up: Arc::clone(&looked_up),
            silent: Arc::clone(&silent),
        };
        let directories = Self {
            directories,
            silent,
            gate,
            reached,
            looked_up,
        };
        (directories, held)
    }

    /// The lookup of a name: it holds a thread of the runtime, as the one of the
    /// system does, and nothing can cancel it.
    fn look_up(&self) -> tokio::task::JoinHandle<()> {
        let (gate, ended) = (self.gate.clone(), Arc::clone(&self.looked_up));
        let reached = self.reached.clone();
        tokio::task::spawn_blocking(move || {
            let _ = reached.send(());
            gate.stand();
            ended.store(true, Ordering::SeqCst);
        })
    }
}

impl DirectoryConnector for SilentDirectories {
    type Node = SilentDirectory;

    async fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<SilentDirectory, TransportError> {
        let silent = *self.silent.lock().unwrap_or_else(PoisonError::into_inner);
        match silent {
            Silent::AtTheDial => {
                let _ = self.reached.send(());
                self.gate.opened().await;
            }
            Silent::Never | Silent::AtTheAnswer(_) => {}
            Silent::LookupLeftBehind => {
                drop(self.look_up());
                return Err(TransportError::TimedOut);
            }
            Silent::AtTheLookup => {
                let _ = self.look_up().await;
            }
        }
        let node = self.directories.connect_directory(entry, address).await?;
        Ok(SilentDirectory {
            node,
            silent,
            taken: 0,
            of: self.clone(),
        })
    }
}

/// One connection to a [`SilentDirectories`].
pub struct SilentDirectory {
    node: MemoryDirectory,
    silent: Silent,
    taken: usize,
    of: SilentDirectories,
}

impl DirectoryNode for SilentDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        let answer = self.node.request(request, via).await;
        self.taken += 1;
        if self.silent == Silent::AtTheAnswer(self.taken) {
            let _ = self.of.reached.send(());
            self.of.gate.opened().await;
        }
        answer
    }
}

/// A place of this computer that takes every connection and says nothing. The
/// drop closes the place and every connection.
pub struct SilentNode {
    place: SocketAddr,
    stopping: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
}

impl SilentNode {
    /// The place, and what has a message for each connection that came.
    pub fn new() -> (Self, Receiver<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0));
        let Ok((listener, place)) = listener.and_then(|open| {
            let place = open.local_addr()?;
            Ok((open, place))
        }) else {
            panic!("no free port")
        };
        let (came, says) = mpsc::channel();
        let stopping = Arc::<AtomicBool>::default();
        let accepting = std::thread::spawn({
            let stopping = Arc::clone(&stopping);
            move || {
                let mut open = Vec::new();
                for connection in listener.incoming() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    open.push(connection);
                    let _ = came.send(());
                }
            }
        });
        let node = Self {
            place,
            stopping,
            accepting: Some(accepting),
        };
        (node, says)
    }

    /// The address of a node with the id `id` at this place.
    pub fn node(&self, id: &str) -> String {
        format!("/ip4/127.0.0.1/tcp/{}/p2p/{id}", self.place.port())
    }
}

impl Drop for SilentNode {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // A connection of its own wakes the thread, which then ends.
        let woken = TcpStream::connect(self.place);
        assert!(
            !matches!(&woken, Err(error) if error.kind() == ErrorKind::PermissionDenied),
            "the place cannot be closed"
        );
        if let Some(accepting) = self.accepting.take() {
            let _ = accepting.join();
        }
    }
}

/// Waits until the silence was reached: from here on the call really waits.
pub fn wait_for(reached: &Receiver<()>) {
    if let Err(error) = reached.recv_timeout(STARTS) {
        panic!("no node was asked: {error}");
    }
}

/// What a script says of the step that must wait for no node.
pub struct Step(Sender<()>);

impl Step {
    /// Runs `step`, whose time counts.
    pub fn run<T>(&self, step: impl FnOnce() -> T) -> T {
        let _ = self.0.send(());
        let done = step();
        let _ = self.0.send(());
        done
    }
}

/// Runs `script` on a thread of its own, with the backend it makes there, and
/// fails when a step of it takes longer than [`NO_WAIT`]. `let_go` ends every
/// silence. It runs before the thread is joined, so the script ends.
pub fn without_a_wait(let_go: impl FnOnce(), script: impl FnOnce(&Step) + Send + 'static) {
    let (says, told) = mpsc::channel();
    let thread = std::thread::spawn(move || script(&Step(says)));
    let mut late = false;
    // A script that ends, or fails, closes the channel.
    while told.recv().is_ok() {
        if told.recv_timeout(NO_WAIT) == Err(RecvTimeoutError::Timeout) {
            late = true;
            break;
        }
    }
    let_go();
    let ended = thread.join();
    assert!(!late, "the step waited for a node");
    if let Err(panic) = ended {
        resume_unwind(panic);
    }
}
