// SPDX-License-Identifier: AGPL-3.0-only
//! Test helpers: a client that speaks `/pigeon/mailbox/1` and the directory
//! protocol, and node processes.
#![allow(dead_code, reason = "each test binary uses a subset")]

use std::{
    collections::{HashMap, HashSet},
    io::{BufRead as _, BufReader},
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr, PeerId,
    identity::Keypair,
    request_response::{self, OutboundFailure},
    swarm::ConnectionId,
};
use pigeon_crypto::{
    admission_token::AdmissionToken,
    node_keys::{
        NodeInstance, NodeSecret, OperatorKey, open_identity_seed, open_node_secret,
        seal_new_identity_seed, seal_new_node_secret,
    },
};
use pigeon_net::budget::ByteBudget;
use pigeon_node::{
    connection_gate::{GateConfig, GateLimits, ListedSources, PrefixLengths},
    identity::NodeKeypair,
    nonce_source::{NonceSource, SystemNonceSource},
};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{clock::SystemClock, locked_memory::LockedBytes};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::{challenge::ChallengeNonce, mailbox_id::MailboxId, mailbox_v1 as v1};

use self::client_swarm::{ClientEvent, ClientSwarm};

pub mod circuit;
pub mod client_swarm;
pub mod driven_node;
pub mod fixture;
pub mod intro_node;
pub mod linking;
pub mod log_watch;
pub mod mailbox_owner;
pub mod notify_client;
pub mod proof_peer;
pub mod punch_by_hand;
pub mod punch_node;
pub mod quic_wire;
pub mod raw_streams;
pub mod raw_v1;
pub mod records;
pub mod relay_peer;
pub mod routers;
pub mod scripted_peer;
pub mod served;
pub mod stall;

pub const WAIT: Duration = Duration::from_secs(30);

/// The operator key of every node process that a helper of this crate starts:
/// the same bytes every time, so a node restarted on its data directory opens
/// its own sealed files again.
pub const OPERATOR_KEY_BYTES: [u8; 32] = [0x5a; 32];

/// A key that no other call of this test process returned: the process id and a
/// counter are the seed. Tests never draw a key from the generator of libp2p
/// (the node bans it, ADR 0031 section 5.5), and a test peer needs distinct
/// keys, not unpredictable ones.
pub fn test_keypair() -> Keypair {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut seed = [0_u8; 32];
    seed[..8].copy_from_slice(&u64::from(std::process::id()).to_be_bytes());
    seed[8..16].copy_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    Keypair::ed25519_from_bytes(seed).unwrap()
}

/// A gate of eight of everything, with an IPv4 prefix of 24 bits and nobody configured or
/// listed: a test lowers the limit it is about.
pub fn small_gate() -> GateConfig {
    GateConfig {
        limits: GateLimits {
            max_pending_incoming: 8,
            max_pending_quic: 8,
            max_established_incoming: 8,
            max_established_per_peer: 8,
            max_incoming_per_prefix: 8,
            max_pending_per_prefix: 8,
            max_pending_per_ipv6_48: 8,
            max_incoming_per_ipv6_48: 8,
            max_pending_per_ipv6_32: 8,
            max_incoming_per_ipv6_32: 8,
            peer_reserved_slots: 0,
            handshake_timeout: Duration::from_secs(5),
            prefixes: PrefixLengths::new(24, 56).unwrap(),
        },
        configured_peers: HashSet::new(),
        listed_sources: ListedSources::default(),
        max_waiting_quic: 8,
    }
}

/// A private directory holding the operator key file [`OPERATOR_KEY_BYTES`]
/// (mode `0600`), outside every data directory. The node refuses a start
/// without the file.
pub struct OperatorKeyDir {
    directory: tempfile::TempDir,
}

impl OperatorKeyDir {
    pub fn new() -> Self {
        let directory = pigeon_platform::data_dir::private_tempdir().unwrap();
        let file = directory.path().join("operator-key");
        std::fs::write(&file, OPERATOR_KEY_BYTES).unwrap();
        assert!(pigeon_platform::data_dir::set_permission_bits(&file, 0o600).unwrap());
        Self { directory }
    }

    /// The key file.
    pub fn file(&self) -> std::path::PathBuf {
        self.directory.path().join("operator-key")
    }
}

/// `peer` asking for a challenge from one source prefix, as the book counts it. Every test peer
/// shares the prefix, so a test that fills one prefix says so with its own `Asker`.
pub fn asker(peer: &PeerId) -> pigeon_node::challenge::Asker {
    pigeon_node::challenge::Asker {
        peer: *peer,
        source: Some(pigeon_node::connection_gate::SourceKeys::single_level(
            pigeon_node::connection_gate::SourcePrefix::V4(1),
        )),
    }
}

/// An admission under `policy` for a request that carries no token, comes from no source and
/// is made at time zero.
pub fn admission_under(
    policy: pigeon_node::registry::AdmissionPolicy,
) -> pigeon_node::registry::Admission {
    pigeon_node::registry::Admission {
        policy,
        token: None,
        source: None,
        now_ms: 0,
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

/// A holder of a key that no other call of this test process returned: a new
/// node secret and identity seed are sealed and opened under the test operator
/// key, the way a start does (ADR 0031 section 5.5: the node builds its swarm
/// from the holder only, and no test has a way around it).
pub fn test_node_keypair() -> NodeKeypair {
    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().copy_from_slice(&OPERATOR_KEY_BYTES);
    let key = OperatorKey::from_file_block(&charter, block).unwrap();
    let instance = NodeInstance::Public;
    let secret_file = seal_new_node_secret(&charter, &key, &instance, &SystemClock).unwrap();
    let secret = open_node_secret(&charter, &key, &instance, secret_file.as_bytes()).unwrap();
    let seed_file =
        seal_new_identity_seed(&charter, &key, &secret, &instance, &SystemClock).unwrap();
    let seed = open_identity_seed(&charter, &key, &instance, seed_file.as_bytes()).unwrap();
    NodeKeypair::from_identity_seed(seed).unwrap()
}

/// A node secret that no other call returned: a new one sealed and opened under
/// the test operator key, as a first start makes it.
pub fn test_node_secret() -> NodeSecret {
    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().copy_from_slice(&OPERATOR_KEY_BYTES);
    let key = OperatorKey::from_file_block(&charter, block).unwrap();
    let instance = NodeInstance::Public;
    let secret_file = seal_new_node_secret(&charter, &key, &instance, &SystemClock).unwrap();
    open_node_secret(&charter, &key, &instance, secret_file.as_bytes()).unwrap()
}

/// The hedged nonce source of the node over [`test_node_secret`] and the
/// system clock, as the start builds it.
pub fn test_nonce_source() -> Arc<dyn NonceSource> {
    Arc::new(SystemNonceSource::new(
        &NodeCharter::mint(),
        &test_node_secret(),
        Arc::new(SystemClock),
    ))
}

/// A fresh admission token, as the issuing command draws it from a node secret.
pub fn new_admission_token() -> AdmissionToken {
    AdmissionToken::draw(&NodeCharter::mint(), &test_node_secret(), &SystemClock).unwrap()
}

/// A minimal client of a public node: it asks on `/pigeon/mailbox/1`, on the
/// directory protocol and on the notify protocols, and holds no proof of work.
/// [`TestClient::node`] is the other kind of peer, a node that proves itself.
pub struct TestClient {
    swarm: ClientSwarm,
    /// Peers whose identity a completed handshake proved: the only source of
    /// the node peer id that goes into a signed message.
    authenticated: HashSet<PeerId>,
    /// The connection each peer was dialled on, which a notify stream runs on.
    connections: HashMap<PeerId, ConnectionId>,
}

impl TestClient {
    pub fn new() -> Self {
        Self::with_request_timeout(Duration::from_secs(30))
    }

    /// A node that a test lists with `--peer`: it has the identity of `node`
    /// and proves itself on every connection it dials.
    pub fn node(node: &fixture::NodeIdentity) -> Self {
        Self::from_swarm(ClientSwarm::node(node, Duration::from_secs(30)))
    }

    /// A client whose own request timeout is `request_timeout`, for a test that
    /// waits for a request the node never answers.
    pub fn with_request_timeout(request_timeout: Duration) -> Self {
        Self::from_swarm(ClientSwarm::client(&test_keypair(), request_timeout))
    }

    fn from_swarm(swarm: ClientSwarm) -> Self {
        Self {
            swarm,
            authenticated: HashSet::new(),
            connections: HashMap::new(),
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
        let connection = tokio::time::timeout(WAIT, async {
            loop {
                if let ClientEvent::Connected {
                    peer: connected,
                    connection,
                } = self.swarm.select_next_some().await
                    && connected == peer
                {
                    return connection;
                }
            }
        })
        .await
        .expect("timed out connecting");
        self.authenticated.insert(peer);
        self.connections.insert(peer, connection);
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
                    ClientEvent::Connected {
                        peer: connected,
                        connection,
                    } if connected == peer => {
                        return Some(connection);
                    }
                    ClientEvent::DialFailed => return None,
                    _ => {}
                }
            }
        })
        .await
        .expect("timed out connecting");
        if let Some(connection) = connected {
            self.authenticated.insert(peer);
            self.connections.insert(peer, connection);
        }
        connected.is_some()
    }
}

impl TestClient {
    /// Sends one request on `/pigeon/mailbox/1` and waits for its response.
    pub async fn request_v1(
        &mut self,
        peer: PeerId,
        request: v1::Request,
    ) -> Result<v1::Response, OutboundFailure> {
        let id = self.swarm.mailbox_v1().send_request(&peer, request.into());
        tokio::time::timeout(WAIT, async {
            loop {
                match self.swarm.select_next_some().await {
                    ClientEvent::MailboxV1(request_response::Event::Message {
                        message:
                            request_response::Message::Response {
                                request_id,
                                response,
                            },
                        ..
                    }) if request_id == id => return Ok(response.into_response()),
                    ClientEvent::MailboxV1(request_response::Event::OutboundFailure {
                        request_id,
                        error,
                        ..
                    }) if request_id == id => return Err(error),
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
        let id = self.swarm.directory().send_request(&peer, request.into());
        tokio::time::timeout(WAIT, async {
            loop {
                match self.swarm.select_next_some().await {
                    ClientEvent::Directory(request_response::Event::Message {
                        message:
                            request_response::Message::Response {
                                request_id,
                                response,
                            },
                        ..
                    }) if request_id == id => return Ok(response.into_response()),
                    ClientEvent::Directory(request_response::Event::OutboundFailure {
                        request_id,
                        error,
                        ..
                    }) if request_id == id => return Err(error),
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
    /// Kept so the key file lives as long as the process.
    _operator_key: OperatorKeyDir,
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
    ///
    /// A directory that exists and holds no node key file gets the fixture
    /// identity A first, so the start does not grind a proof of work (ADR 0034
    /// section 2.4); a directory that does not exist is left to the node.
    pub fn spawn(data_dir: &Path, args: &[&str]) -> Self {
        Self::spawn_with_log(data_dir, args, "info")
    }

    /// Like [`NodeProcess::spawn`] with `rust_log` as the value of `RUST_LOG`.
    pub fn spawn_with_log(data_dir: &Path, args: &[&str], rust_log: &str) -> Self {
        fixture::provision_if_fresh(data_dir, fixture::Fixture::A);
        Self::start(data_dir, args, rust_log)
    }

    /// Starts the node on the data directory of a fixture, as it is.
    pub fn spawn_in(directory: &fixture::FixtureDir, args: &[&str]) -> Self {
        Self::start(&directory.data(), args, "info")
    }

    /// Starts the node on `data_dir` as it is, waits for it to exit with a
    /// failure and returns what it said on stderr. For a start that must be
    /// refused.
    pub fn refused_start(data_dir: &Path, args: &[&str]) -> String {
        let mut node = Self::start(data_dir, args, "info");
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = node.child.try_wait().expect("cannot poll the node") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the node did not refuse the start"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(!status.success(), "the start was not refused");
        drain(&node.stderr)
    }

    fn start(data_dir: &Path, args: &[&str], rust_log: &str) -> Self {
        let operator_key = OperatorKeyDir::new();
        let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
            .args(args)
            .arg("--data-dir")
            .arg(data_dir)
            .arg("--operator-key-file")
            .arg(operator_key.file())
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
            _operator_key: operator_key,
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

    /// The next log line on stderr that contains every string in `needles`.
    pub fn wait_log(&self, needles: &[&str]) -> String {
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let Ok(line) = self.stderr.recv_timeout(left) else {
                break;
            };
            if needles.iter().all(|needle| line.contains(needle)) {
                return line;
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
