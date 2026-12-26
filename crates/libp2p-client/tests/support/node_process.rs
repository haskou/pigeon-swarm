// SPDX-License-Identifier: AGPL-3.0-only
//! The real `pigeon-node` binary as a child process, for the tests that put the
//! adapters of this crate on the real wire. This crate cannot depend on the
//! node crate (ADR 0004: `sdk` and `node` never see each other), so the tests
//! run the binary, the way an operator does, and talk to it over TCP on the
//! loopback address. The tests of `pigeon-cli`, which cannot depend on the node
//! crate either, include this file with `#[path]`.
//!
//! The binary is built before the run, by a separate build the recipes make, and
//! its path is read from `PIGEON_NODE_BIN`: a test never starts a build.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    io::{BufRead as _, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use pigeon_platform::clock::{Clock as _, SystemClock};

// The resolution of the binary path has its own file: its tests run once, in
// `tests/node_binary_path.rs`, and not in every test binary that starts a node.
#[path = "node_binary_path.rs"]
mod binary_path;
use binary_path::{NODE_BINARY_VARIABLE, TARGET_DIRECTORY_VARIABLE, resolve_node_binary};

// The sealed identities of the node tests (see the file): a node grinds a real
// proof of work for a key that has none (19 s on average, ADR 0034 section 2.4),
// and a copy of a fixture holds a key with its proof.
#[path = "../../../node/tests/integration/fixtures/node_identities.rs"]
mod node_identities;

/// How long to wait for a node to say where it listens.
const START_TIMEOUT: Duration = Duration::from_secs(30);

/// The flags of a node that takes new mailboxes, up to 16.
pub const MAILBOX_FLAGS: [&str; 4] = ["--mailbox-admission", "open", "--max-mailboxes", "16"];

/// The flags of a node that takes the records of new identities, up to 10, of
/// the network `public`.
pub const IDENTITY_FLAGS: [&str; 3] = ["--allow-new-identities", "--max-identities", "10"];

/// The private network that a test node can serve (`--private-network`), its id `n1` in
/// hexadecimal.
pub const PRIVATE_NETWORK: &str = "6e31";

/// The key file of [`PRIVATE_NETWORK`]: `pnet.<SHA-256 of the id>.v1`.
const PRIVATE_NETWORK_KEY_FILE: &str =
    "pnet.676b8bb84ce7267dd520deca4811c8f10a53e636352f06987f42fe425acedd80.v1";

/// The content of [`PRIVATE_NETWORK_KEY_FILE`], sealed under the test operator key of
/// [`operator_key_file`]: public test data, never for a real network. No command of the node makes
/// this file, and no test of a client crate may hold the charter that sealing it takes. The node
/// opens it at its start and refuses to start when it does not open. To make a new one, call
/// `pigeon_crypto::node_keys::seal_network_key_for_tests` with that operator key and the id `n1`.
const PRIVATE_NETWORK_KEY: &[u8; 65] =
    b"\x01\x03\x02\x6e\x31\x9a\x1c\x6f\xa1\x63\xfb\xfa\xa9\xdf\x74\xce\x39\xd6\xc1\x9f\x27\xc5\
      \x2a\x24\x73\x89\x99\x23\x03\x6b\x5c\x55\xed\x31\x17\x64\xbc\xab\xf7\x20\x00\xaa\x20\xb0\
      \xc7\xab\xdf\x1d\x89\x89\x2f\xba\xb8\xde\x83\x7f\xd8\x07\x35\xd8\xeb\xc6\xdc\xaa\xd7";

/// The request rate and burst of the busy presets.
const BUSY_REQUESTS_PER_SECOND: usize = 200;

/// Path of the prebuilt `pigeon-node` (`PIGEON_NODE_BIN`). Panics, naming the
/// reason, when it is unset, missing or not `<CARGO_TARGET_DIR>/prebuilt/pigeon-node`.
pub fn node_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        resolve_node_binary(
            std::env::var_os(NODE_BINARY_VARIABLE),
            std::env::var_os(TARGET_DIRECTORY_VARIABLE),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    })
}

/// A private directory with an operator key file in it (mode `0600`, outside
/// every data directory), which the node refuses to serve without, and the
/// path of the file.
pub fn operator_key_file() -> (tempfile::TempDir, PathBuf) {
    let directory = pigeon_platform::data_dir::private_tempdir().unwrap();
    let file = directory.path().join("operator-key");
    write_private(&file, &[0x5a_u8; 32]);
    (directory, file)
}

/// The number of the next fixture identity: one counter for every node of the process, so the
/// nodes of a test, whichever way they start, take the fixtures one after the other.
static NEXT_IDENTITY: AtomicUsize = AtomicUsize::new(0);

/// Puts a fixture identity, with its floor proof, into the empty data directory
/// `data`: the six fixtures follow one another, so a test that starts at most six
/// identity numbers gets six different `PeerId`s. A plain node takes one number;
/// `spawn_on_port` takes two, one for the node and one for its successor.
pub fn provision_identity(data: &Path) {
    provision_identity_number(data, NEXT_IDENTITY.fetch_add(1, Ordering::Relaxed));
}

/// Puts the fixture identity of `number` (modulo the six fixtures) into `data`. Two numbers
/// that follow one another are two different identities.
fn provision_identity_number(data: &Path, number: usize) {
    let identity = node_identities::ALL[number % node_identities::ALL.len()];
    for (name, bytes) in [
        ("node-secret.public.v1", identity.node_secret()),
        ("identity.public.v1", identity.identity()),
        ("node-proof.public.v1", identity.floor_proof().to_vec()),
    ] {
        write_private(&data.join(name), &bytes);
    }
}

/// Writes a file that only its owner reads, as the node asks of its key files.
fn write_private(file: &Path, bytes: &[u8]) {
    pigeon_test_support::files::write(file, bytes).unwrap();
    assert!(pigeon_platform::data_dir::set_permission_bits(file, 0o600).unwrap());
}

/// A `pigeon-node` child process with its own data directory. Killed when
/// dropped.
pub struct NodeProcess {
    child: Child,
    stdout: mpsc::Receiver<String>,
    stderr_lines: mpsc::Receiver<String>,
    /// Every line of both streams, kept for the scans that read the logs.
    log: Arc<Mutex<Vec<u8>>>,
    data: tempfile::TempDir,
    /// The directory of the operator key file, outside the data directory; it
    /// lives as long as the node.
    _operator_key: tempfile::TempDir,
    /// The operator key file inside `_operator_key`.
    operator_key_file: PathBuf,
    /// The flags the node was started with, so a restart serves the same way.
    flags: Vec<String>,
    /// The address the node listens on, so a restart listens in the same place.
    listen: String,
    /// The fixture identity the node started with, so its successor has another one.
    identity: usize,
}

/// The pieces of a started child.
struct Started {
    child: Child,
    stdout: mpsc::Receiver<String>,
    stderr_lines: mpsc::Receiver<String>,
}

/// The listen address of a node that takes any free loopback TCP port.
const ANY_PORT: &str = "/ip4/127.0.0.1/tcp/0";

/// Starts `pigeon-node` on the data directory `data`, listening on `listen`, with `extra` flags,
/// and pumps both of its streams into `log`.
fn start(
    data: &Path,
    operator_key_file: &Path,
    listen: &str,
    extra: &[String],
    log: &Arc<Mutex<Vec<u8>>>,
) -> Started {
    let mut child = Command::new(node_binary())
        .args(["--listen", listen])
        .args(extra)
        .arg("--data-dir")
        .arg(data)
        .arg("--operator-key-file")
        .arg(operator_key_file)
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "warn")
        // The node refuses to start with a TLS key log.
        .env_remove("SSLKEYLOGFILE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-node");
    let stdout = pump(child.stdout.take().unwrap(), Arc::clone(log));
    let stderr_lines = pump(child.stderr.take().unwrap(), Arc::clone(log));
    Started {
        child,
        stdout,
        stderr_lines,
    }
}

fn pump(
    reader: impl std::io::Read + Send + 'static,
    log: Arc<Mutex<Vec<u8>>>,
) -> mpsc::Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(reader).lines().map_while(Result::ok) {
            {
                let mut kept = log.lock().unwrap();
                kept.extend_from_slice(line.as_bytes());
                kept.push(b'\n');
            }
            // The receiver may be gone: the log keeps the line all the same.
            let _ = sender.send(line);
        }
    });
    receiver
}

impl NodeProcess {
    /// Starts a node that takes new mailboxes (up to 16) on a loopback TCP
    /// port of its choosing.
    pub fn spawn() -> Self {
        Self::spawn_with(&MAILBOX_FLAGS)
    }

    /// Starts a node with `extra` flags on a loopback TCP port of its choosing.
    pub fn spawn_with(extra: &[&str]) -> Self {
        Self::spawn_listening(
            ANY_PORT,
            extra,
            NEXT_IDENTITY.fetch_add(1, Ordering::Relaxed),
        )
    }

    /// A loopback TCP port that no process holds at this moment.
    pub fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    /// Starts a node with `extra` flags on the loopback TCP `port`. A test that wants two nodes
    /// at one address starts this one and then its [`NodeProcess::successor`]: the second node
    /// takes the port of the first.
    pub fn spawn_on_port(port: u16, extra: &[&str]) -> Self {
        // Two numbers of the one counter: the successor takes the second of the pair.
        Self::spawn_listening(
            &format!("/ip4/127.0.0.1/tcp/{port}"),
            extra,
            NEXT_IDENTITY.fetch_add(2, Ordering::Relaxed),
        )
    }

    /// Stops this node and starts another one, with another `PeerId` and an empty data
    /// directory, on the same address with the same flags: the node that a client finds at an
    /// address it knows after the machine behind it was replaced. Panics for a node that did
    /// not start on a fixed port ([`NodeProcess::spawn_on_port`]).
    pub fn successor(self) -> Self {
        assert!(
            !self.listen.ends_with("/tcp/0"),
            "only a node on a fixed port has a successor at its address"
        );
        let flags: Vec<String> = self.flags.clone();
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        let (listen, identity) = (self.listen.clone(), self.identity + 1);
        // Dropping kills the process and waits for it, which frees the port.
        drop(self);
        Self::spawn_listening(&listen, &flags, identity)
    }

    /// Starts a node with `extra` flags listening on `listen`, with the fixture identity
    /// `identity`.
    fn spawn_listening(listen: &str, extra: &[&str], identity: usize) -> Self {
        // The node refuses a data directory that others can reach, and
        // `tempdir()` makes `0777 & !umask`.
        let data = pigeon_platform::data_dir::private_tempdir().unwrap();
        provision_identity_number(data.path(), identity);
        if extra.contains(&PRIVATE_NETWORK) {
            write_private(
                &data.path().join(PRIVATE_NETWORK_KEY_FILE),
                PRIVATE_NETWORK_KEY,
            );
        }
        let (operator_key, operator_key_file) = operator_key_file();
        let flags: Vec<String> = extra.iter().map(|flag| (*flag).to_owned()).collect();
        let log = Arc::new(Mutex::new(Vec::new()));
        let started = start(data.path(), &operator_key_file, listen, &flags, &log);
        Self {
            child: started.child,
            stdout: started.stdout,
            stderr_lines: started.stderr_lines,
            log,
            data,
            _operator_key: operator_key,
            operator_key_file,
            flags,
            listen: listen.to_owned(),
            identity,
        }
    }

    /// The process id of the node, for a caller that must freeze it from a thread that cannot
    /// share this value ([`NodeProcess::pause`] needs the value itself).
    pub fn process_id(&self) -> u32 {
        self.child.id()
    }

    /// Freezes the node (`SIGSTOP`): its sockets stay open, so a connection to it
    /// hangs until the client's timeout, as with a node that does not answer. The
    /// node keeps its address (a restart would make a new peer id).
    pub fn pause(&self) {
        self.signal("STOP");
    }

    /// Lets a node frozen by [`NodeProcess::pause`] run again.
    pub fn resume(&self) {
        self.signal("CONT");
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.child.id().to_string())
            .status()
            .expect("cannot run kill");
        assert!(status.success(), "kill -{name} failed");
    }

    /// A node that admits new mailboxes only with a token, its loopback
    /// address, and `tokens` printed tokens that it issued (it keeps room for
    /// as many mailboxes). The tokens are issued by the real binary between
    /// two runs on one data directory, so the peer id stays; the address is
    /// the one of the second run, and the output of the issue runs is not part
    /// of [`NodeProcess::log_bytes`].
    pub fn token_node(tokens: usize) -> (Self, String, Vec<String>) {
        let limit = tokens.max(1).to_string();
        let mut node =
            Self::spawn_with(&["--mailbox-admission", "token", "--max-mailboxes", &limit]);
        // The first run makes the registry and the sealed node secret that
        // `admission-token issue` opens; it takes the data-directory lock
        // until it is stopped.
        node.address();
        node.stop();
        let printed = (0..tokens)
            .map(|_| node.issue_token(&["--mailbox-admission", "token", "--max-mailboxes", &limit]))
            .collect();
        node.restart();
        let address = node.address();
        (node, address, printed)
    }

    /// [`NodeProcess::busy_identities_and_mailboxes`] that serves [`PRIVATE_NETWORK`] too, its
    /// address, and `tokens` printed tokens for the mailboxes of that network, issued as in
    /// [`NodeProcess::token_node`]. No account is a member yet ([`NodeProcess::add_member`]).
    pub fn with_private_mailboxes(tokens: usize) -> (Self, String, Vec<String>) {
        let limit = format!("{PRIVATE_NETWORK}={}", tokens.max(1));
        let network = [
            "--private-network",
            PRIVATE_NETWORK,
            "--private-max-mailboxes",
            &limit,
        ];
        let (mut node, _address) = Self::busy_identities_and_mailboxes_with(&network);
        node.stop();
        let printed = (0..tokens).map(|_| node.issue_token(&network)).collect();
        node.restart();
        let address = node.address();
        (node, address, printed)
    }

    /// Stops the process and waits for it, which releases the data-directory lock.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Starts the process again on the same data directory, with the same flags. On a fixed port
    /// it is the same node at the same address, once [`NodeProcess::address`] returned.
    pub fn restart(&mut self) {
        let started = start(
            self.data.path(),
            &self.operator_key_file,
            &self.listen,
            &self.flags,
            &self.log,
        );
        self.child = started.child;
        self.stdout = started.stdout;
        self.stderr_lines = started.stderr_lines;
    }

    /// Stops the process and starts it again with the flags `extra` instead of the ones it had, on
    /// the same data directory and the same address.
    pub fn restart_with(&mut self, extra: &[&str]) {
        self.stop();
        self.flags = extra.iter().map(|flag| (*flag).to_owned()).collect();
        self.restart();
    }

    /// Runs `admission-token issue` of the stopped node with the flags `network`, for the private
    /// network that they name or else the public one, and returns the token it printed.
    fn issue_token(&self, network: &[&str]) -> String {
        let of_private = ["--network", PRIVATE_NETWORK];
        let named = network.contains(&PRIVATE_NETWORK).then_some(of_private);
        let output = Command::new(node_binary())
            .args(network)
            .arg("--data-dir")
            .arg(self.data.path())
            .arg("--operator-key-file")
            .arg(&self.operator_key_file)
            .args(["admission-token", "issue"])
            .args(named.iter().flatten())
            .env("NO_COLOR", "1")
            .env("RUST_LOG", "warn")
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::null())
            .output()
            .expect("cannot run pigeon-node admission-token issue");
        assert!(output.status.success(), "admission-token issue failed");
        String::from_utf8(output.stdout)
            .expect("the issue output is text")
            .lines()
            .find_map(|line| line.strip_prefix("token "))
            .expect("the issue output has a token line")
            .to_owned()
    }

    /// Runs `network-member add` as the owner does beside the running node: the account of the
    /// records in `file` enters [`PRIVATE_NETWORK`]. The node takes the change at its next look.
    /// Returns what the command printed.
    pub fn add_member(&self, file: &Path) -> String {
        let output = Command::new(node_binary())
            .args(["--private-network", PRIVATE_NETWORK, "--data-dir"])
            .arg(self.data.path())
            .arg("--operator-key-file")
            .arg(&self.operator_key_file)
            .args(["network-member", "add", "--network", PRIVATE_NETWORK])
            .arg(file)
            .env("NO_COLOR", "1")
            .env("RUST_LOG", "warn")
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::null())
            .output()
            .expect("cannot run pigeon-node network-member add");
        assert!(output.status.success(), "network-member add failed");
        String::from_utf8(output.stdout).expect("the answer is text")
    }

    /// A node that takes new mailboxes, and its address.
    pub fn mailboxes() -> (Self, String) {
        Self::serving(&[&MAILBOX_FLAGS], None)
    }

    /// A node that takes the records of new identities of the network
    /// `public`, and its address.
    pub fn identities() -> (Self, String) {
        Self::serving(&[&IDENTITY_FLAGS], None)
    }

    /// A node that takes new mailboxes and the records of new identities of
    /// the network `public`, and its address.
    pub fn identities_and_mailboxes() -> (Self, String) {
        Self::serving(&[&MAILBOX_FLAGS, &IDENTITY_FLAGS], None)
    }

    /// [`NodeProcess::identities`] at the busy request rate of
    /// [`NodeProcess::busy_identities_and_mailboxes_at`].
    pub fn busy_identities() -> (Self, String) {
        Self::serving(&[&IDENTITY_FLAGS], Some(BUSY_REQUESTS_PER_SECOND))
    }

    /// [`NodeProcess::identities_and_mailboxes`] at the busy request rate of
    /// [`NodeProcess::busy_identities_and_mailboxes_at`].
    pub fn busy_identities_and_mailboxes() -> (Self, String) {
        Self::busy_identities_and_mailboxes_at(BUSY_REQUESTS_PER_SECOND)
    }

    /// [`NodeProcess::identities_and_mailboxes`] that serves `requests` requests
    /// a second to one connection, with a burst of as many
    /// (`--requests-per-second`, `--request-burst`, spec section 4.5). The node
    /// drops, unanswered, every request of a connection over its bucket (default
    /// 10 a second, burst 20), and a connection of a source prefix takes over the
    /// bucket that an earlier connection of the same prefix left parked, spent as
    /// it was; every connection of a test comes from the one loopback prefix. A
    /// test that sends its requests faster than the default bucket refills raises
    /// the limit, so the node answers every request whatever the speed of its
    /// disk.
    pub fn busy_identities_and_mailboxes_at(requests: usize) -> (Self, String) {
        Self::serving(&[&MAILBOX_FLAGS, &IDENTITY_FLAGS], Some(requests))
    }

    /// [`NodeProcess::busy_identities_and_mailboxes`] with the flags `extra`
    /// besides, for the test that is about one of them.
    pub fn busy_identities_and_mailboxes_with(extra: &[&str]) -> (Self, String) {
        Self::serving(
            &[&MAILBOX_FLAGS, &IDENTITY_FLAGS, extra],
            Some(BUSY_REQUESTS_PER_SECOND),
        )
    }

    /// [`NodeProcess::busy_identities_and_mailboxes`] on a fixed loopback port, for a test that
    /// stops the node and starts it again where its clients look for it.
    pub fn busy_identities_and_mailboxes_on_a_fixed_port() -> (Self, String) {
        let requests = BUSY_REQUESTS_PER_SECOND.to_string();
        let rate = [
            "--requests-per-second",
            &requests,
            "--request-burst",
            &requests,
        ];
        let flags = [&MAILBOX_FLAGS[..], &IDENTITY_FLAGS, &rate].concat();
        let node = Self::spawn_on_port(Self::free_port(), &flags);
        let address = node.address();
        (node, address)
    }

    /// Starts a node with `flag_groups` and, when `requests` is set, that request
    /// rate and burst, and waits for its address.
    fn serving(flag_groups: &[&[&str]], requests: Option<usize>) -> (Self, String) {
        let requests = requests.map(|requests| requests.to_string());
        let mut flags: Vec<&str> = flag_groups.iter().copied().flatten().copied().collect();
        if let Some(requests) = &requests {
            flags.extend([
                "--requests-per-second",
                requests,
                "--request-burst",
                requests,
            ]);
        }
        let node = Self::spawn_with(&flags);
        let address = node.address();
        (node, address)
    }

    /// The loopback TCP address of the node, ending in `/p2p/<peer-id>`. The party of the test
    /// types it (`super::type_node`).
    pub fn address(&self) -> String {
        let deadline = SystemClock.now() + START_TIMEOUT;
        while let Ok(left) = deadline.duration_since(SystemClock.now()) {
            let Ok(line) = self.stdout.recv_timeout(left) else {
                break;
            };
            if let Some(address) = line.strip_prefix("LISTEN ")
                && address.contains("127.0.0.1")
                && address.contains("/tcp/")
            {
                super::type_node(address);
                return address.to_owned();
            }
        }
        panic!("the node did not report a loopback TCP address");
    }

    /// The data directory of the node: its databases are files in it.
    pub fn data_dir(&self) -> &Path {
        self.data.path()
    }

    /// Everything the node has written to both streams so far, as bytes.
    pub fn log_bytes(&self) -> Vec<u8> {
        self.log.lock().unwrap().clone()
    }

    /// Everything the node has written to its error stream so far.
    pub fn error_output(&self) -> String {
        let mut text = String::new();
        while let Ok(line) = self.stderr_lines.try_recv() {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
