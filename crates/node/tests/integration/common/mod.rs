// SPDX-License-Identifier: AGPL-3.0-only
//! Test helpers: a client that speaks `/pigeon/mailbox/1` and the directory
//! protocol, and node processes.
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{
    collections::HashSet,
    io::{BufRead as _, BufReader},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId, Swarm,
    futures::StreamExt as _,
    identity::Keypair,
    request_response::{self, OutboundFailure},
    swarm::SwarmEvent,
};
use pigeon_net::budget::ByteBudget;
use pigeon_node::{
    config::Config,
    node::{Behaviour, BehaviourEvent, build_swarm_with_identity},
};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::{challenge::ChallengeNonce, mailbox_id::MailboxId, mailbox_v1 as v1};

pub mod intro_node;
pub mod linking;
pub mod log_watch;
pub mod mailbox_owner;
pub mod raw_streams;
pub mod raw_v1;
pub mod records;
pub mod served;
pub mod stall;

pub const WAIT: Duration = Duration::from_secs(30);

/// The stream cap of a test client: the largest the node accepts, so a client
/// never stops itself before the node's own cap is the one under test.
const CLIENT_STREAM_CAP: usize = 99;

/// `peer` asking for a challenge from one source prefix, as the book counts it. Every test peer
/// shares the prefix, so a test that fills one prefix says so with its own `Asker`.
pub fn asker(peer: &PeerId) -> pigeon_node::challenge::Asker {
    pigeon_node::challenge::Asker {
        peer: *peer,
        source: Some(pigeon_node::connection_gate::SourcePrefix::V4(1)),
    }
}

/// The read budget of a test client or a bare swarm: 1 GiB, which no test
/// fills, so the budget under test is the one of the node and never the
/// client's own.
pub fn client_read_budget() -> std::sync::Arc<ByteBudget> {
    ByteBudget::new(1 << 30)
}

/// The wall clock in milliseconds since the Unix epoch: what a `pigeon-node`
/// process under test reads as its own time.
pub fn unix_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A mailbox id no earlier call of this test process returned and that no
/// other test process returns: the process id in bytes 16 to 23 and a counter
/// in the last eight bytes. The tests need distinct ids, not unpredictable
/// ones, and the node under test cannot tell the two apart.
pub fn random_mailbox() -> MailboxId {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut id = [0_u8; 32];
    id[16..24].copy_from_slice(&u64::from(std::process::id()).to_be_bytes());
    id[24..].copy_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    MailboxId::new(id)
}

/// A request any peer may send and that costs the node one token of the
/// request rate of the connection: a read challenge, which the node issues for
/// any mailbox id, registered or not (ADR 0021 section 2.4). Needs a node that
/// serves `/pigeon/mailbox/1`.
pub fn probe_request() -> v1::Request {
    v1::Request::Challenge(v1::ChallengeRequest::MailboxRead(random_mailbox()))
}

/// Whether `response` is the answer to [`probe_request`].
pub fn is_probe_answer(response: &v1::Response) -> bool {
    matches!(response, v1::Response::Challenge { .. })
}

/// The peer id at the end of a `/p2p/` address.
pub fn peer_of(addr: &Multiaddr) -> PeerId {
    match addr.iter().last() {
        Some(libp2p::multiaddr::Protocol::P2p(id)) => id,
        other => panic!("address without /p2p: {other:?}"),
    }
}

/// A minimal client: same swarm as the node, no store.
pub struct TestClient {
    swarm: Swarm<Behaviour>,
    /// Peers whose identity a completed handshake proved: the only source of
    /// the node peer id that goes into a signed message.
    authenticated: HashSet<PeerId>,
}

impl TestClient {
    pub fn new() -> Self {
        Self::with_keypair(Keypair::generate_ed25519())
    }

    /// A client with a known identity, for a node that lists it with `--peer`.
    pub fn with_keypair(keypair: Keypair) -> Self {
        Self::with_keypair_and_timeout(keypair, Duration::from_secs(30))
    }

    /// A client whose own request timeout is `request_timeout`, for a test that
    /// waits for a request the node never answers.
    pub fn with_request_timeout(request_timeout: Duration) -> Self {
        Self::with_keypair_and_timeout(Keypair::generate_ed25519(), request_timeout)
    }

    fn with_keypair_and_timeout(keypair: Keypair, request_timeout: Duration) -> Self {
        Self {
            swarm: build_swarm_with_identity(
                keypair,
                request_timeout,
                Duration::from_secs(60),
                Config::try_parse_from(["pigeon-node"])
                    .unwrap()
                    .gate_config()
                    .unwrap(),
                CLIENT_STREAM_CAP,
                client_read_budget(),
                client_read_budget(),
            )
            .unwrap(),
            authenticated: HashSet::new(),
        }
    }

    /// The peer id of this client, as a node it connects to names it.
    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// The peer id of a node this client is connected to, as the handshake
    /// authenticated it. Panics for a peer the client never connected to, so a
    /// test cannot sign for a peer id it made up or copied from a message.
    pub fn authenticated_peer(&self, peer: PeerId) -> PeerId {
        assert!(
            self.authenticated.contains(&peer),
            "{peer} was not authenticated by a connection of this client"
        );
        peer
    }

    /// Dials `addr` (ending in `/p2p/..`) and waits until connected.
    pub async fn connect(&mut self, addr: &Multiaddr) -> PeerId {
        let peer = peer_of(addr);
        self.swarm.dial(addr.clone()).unwrap();
        tokio::time::timeout(WAIT, async {
            loop {
                if let SwarmEvent::ConnectionEstablished { peer_id, .. } =
                    self.swarm.select_next_some().await
                    && peer_id == peer
                {
                    return;
                }
            }
        })
        .await
        .expect("timed out connecting");
        self.authenticated.insert(peer);
        peer
    }

    /// Dials `addr` and reports whether the connection was established
    /// (`false` when the node refused it, for example at its connection limits).
    pub async fn try_connect(&mut self, addr: &Multiaddr) -> bool {
        let peer = peer_of(addr);
        self.swarm.dial(addr.clone()).unwrap();
        let connected = tokio::time::timeout(WAIT, async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == peer => {
                        return true;
                    }
                    SwarmEvent::OutgoingConnectionError { .. } => return false,
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out connecting");
        if connected {
            self.authenticated.insert(peer);
        }
        connected
    }
}

impl TestClient {
    /// Sends one request on `/pigeon/mailbox/1` and waits for its response.
    pub async fn request_v1(
        &mut self,
        peer: PeerId,
        request: v1::Request,
    ) -> Result<v1::Response, OutboundFailure> {
        let id = self
            .swarm
            .behaviour_mut()
            .mailbox_v1
            .send_request(&peer, request.into());
        tokio::time::timeout(WAIT, async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(BehaviourEvent::MailboxV1(
                        request_response::Event::Message {
                            message:
                                request_response::Message::Response {
                                    request_id,
                                    response,
                                },
                            ..
                        },
                    )) if request_id == id => return Ok(response.into_response()),
                    SwarmEvent::Behaviour(BehaviourEvent::MailboxV1(
                        request_response::Event::OutboundFailure {
                            request_id, error, ..
                        },
                    )) if request_id == id => return Err(error),
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for a response")
    }

    /// Asks `node` for a challenge to read `mailbox` on `/pigeon/mailbox/1`.
    pub async fn challenge_v1(&mut self, node: PeerId, mailbox: MailboxId) -> ChallengeNonce {
        let request = v1::Request::Challenge(v1::ChallengeRequest::MailboxRead(mailbox));
        match self.request_v1(node, request).await.unwrap() {
            v1::Response::Challenge { nonce } => nonce,
            other => panic!("expected a challenge, got {other:?}"),
        }
    }

    /// The honest read of `owner` at `node`: challenge, proof signed for the
    /// peer id the handshake authenticated, get.
    pub async fn read_v1(&mut self, node: PeerId, owner: &mailbox_owner::Owner) -> v1::Response {
        let nonce = self.challenge_v1(node, owner.id()).await;
        let node = self.authenticated_peer(node);
        self.request_v1(node, owner.get(&node, nonce))
            .await
            .unwrap()
    }

    /// Sends one request on `/pigeon/directory/0` and waits for its response.
    pub async fn directory_request(
        &mut self,
        peer: PeerId,
        request: DirectoryRequest,
    ) -> Result<DirectoryResponse, OutboundFailure> {
        let id = self
            .swarm
            .behaviour_mut()
            .directory
            .send_request(&peer, request.into());
        tokio::time::timeout(WAIT, async {
            loop {
                match self.swarm.select_next_some().await {
                    SwarmEvent::Behaviour(BehaviourEvent::Directory(
                        request_response::Event::Message {
                            message:
                                request_response::Message::Response {
                                    request_id,
                                    response,
                                },
                            ..
                        },
                    )) if request_id == id => return Ok(response.into_response()),
                    SwarmEvent::Behaviour(BehaviourEvent::Directory(
                        request_response::Event::OutboundFailure {
                            request_id, error, ..
                        },
                    )) if request_id == id => return Err(error),
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out waiting for a directory response")
    }
}

/// A `pigeon-node` child process. Killed when dropped.
pub struct NodeProcess {
    child: Child,
    stdout: mpsc::Receiver<String>,
    stderr: mpsc::Receiver<String>,
}

fn pump(reader: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(reader).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// Every remaining line of a stream whose writer has exited, newline-joined.
fn drain(lines: &mpsc::Receiver<String>) -> String {
    let mut text = String::new();
    while let Ok(line) = lines.recv_timeout(Duration::from_secs(5)) {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

impl NodeProcess {
    /// Starts the node binary with `args`, data in `data_dir`, logging at `info`.
    pub fn spawn(data_dir: &Path, args: &[&str]) -> Self {
        Self::spawn_with_log(data_dir, args, "info")
    }

    /// Like [`NodeProcess::spawn`] with `rust_log` as the value of `RUST_LOG`.
    pub fn spawn_with_log(data_dir: &Path, args: &[&str], rust_log: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
            .args(args)
            .arg("--data-dir")
            .arg(data_dir)
            .env("NO_COLOR", "1")
            .env("RUST_LOG", rust_log)
            // The node refuses to start with a TLS key log.
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start pigeon-node");
        let stdout = pump(child.stdout.take().unwrap());
        let stderr = pump(child.stderr.take().unwrap());
        Self {
            child,
            stdout,
            stderr,
        }
    }

    /// The operating-system process id of the node.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The first `LISTEN` address containing `needle` (for example `/tcp/`).
    pub fn listen_addr(&self, needle: &str) -> Multiaddr {
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let line = match self.stdout.recv_timeout(left) {
                Ok(line) => line,
                // The node closed its stdout: it has exited. Say what it said, so
                // a refused start is not read as a missing address.
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                    "the node exited before it reported a listen address containing {needle}; its stderr:\n{}",
                    drain(&self.stderr)
                ),
                Err(mpsc::RecvTimeoutError::Timeout) => break,
            };
            if let Some(addr) = line.strip_prefix("LISTEN ")
                && addr.contains("127.0.0.1")
                && addr.contains(needle)
            {
                return addr.parse().unwrap();
            }
        }
        panic!("node did not report a listen address containing {needle}");
    }

    /// Waits for a log line on stderr containing every string in `needles`.
    pub fn wait_log(&self, needles: &[&str]) {
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let Ok(line) = self.stderr.recv_timeout(left) else {
                break;
            };
            if needles.iter().all(|needle| line.contains(needle)) {
                return;
            }
        }
        panic!("log line with {needles:?} not seen");
    }
}

impl NodeProcess {
    /// Stops the node with SIGTERM and returns everything it still had to say:
    /// `(stdout, stderr)`. Lines already consumed by [`NodeProcess::listen_addr`]
    /// or [`NodeProcess::wait_log`] are not included.
    pub fn stop_and_collect_output(&mut self) -> (String, String) {
        assert!(
            self.stop_gracefully().success(),
            "the node did not stop cleanly"
        );
        (drain(&self.stdout), drain(&self.stderr))
    }

    /// SIGKILL: the node gets no chance to clean up (a crash).
    pub fn kill_abruptly(&mut self) {
        self.child.kill().expect("cannot kill the node");
        self.child.wait().expect("cannot wait for the node");
    }

    /// SIGTERM, as `docker stop` sends it; waits for the node to exit.
    pub fn stop_gracefully(&mut self) -> ExitStatus {
        let sent = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .expect("cannot run kill");
        assert!(sent.success(), "kill -TERM failed");
        self.child.wait().expect("cannot wait for the node")
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
