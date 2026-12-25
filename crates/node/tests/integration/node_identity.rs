// SPDX-License-Identifier: AGPL-3.0-only
//! The persistent node identity with the real binary (ADR 0031 sections 5.2,
//! 5.3 and 5.6 items 3 and 4): one start per row of the state table of section
//! 5.3 rule 8, the same `PeerId` after a restart, and one start per refusal of a
//! sealed file (rule 4). After every refusal the files of the data directory
//! are unchanged: the node never makes or overwrites a node key there.
//!
//! The tests open the sealed files themselves with the opener of
//! `pigeon-crypto`, so a file the node wrote is checked against the operator
//! key and the slot, and the `PeerId` it reports is checked against the seed
//! the file holds. [`fixture`] is shared with `operator_key`, `key_canary` and
//! `command_lock`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use crate::common::fixture::Fixture;
use fixture::{
    CIPHERTEXT_AT, IDENTITY_FILE, KIND_IDENTITY, KIND_NODE_SECRET, NODE_SECRET_FILE, NONCE_AT,
    OPERATOR_KEY, OTHER_OPERATOR_KEY, PUBLIC_FILE_LEN, Place, TAG_AT, file_set, made_file,
    node_secret_opens, peer_of_identity_file, private_node_secret_file, refuse, refused_after,
    rewrite, served_once,
};
use pigeon_platform::{
    data_dir::{prepare_locked, set_permission_bits},
    key_files::permission_bits,
};

/// The helpers of the node key tests: a private place with an operator key
/// file, the node started on it, its refusals, and a snapshot of the files of
/// its data directory.
pub mod fixture {
    use std::{
        collections::BTreeMap,
        fs,
        hash::{DefaultHasher, Hash as _, Hasher as _},
        io::{self, BufRead as _, BufReader},
        path::{Path, PathBuf},
        process::{Child, Command, ExitStatus, Stdio},
        sync::mpsc,
        time::{Duration, Instant},
    };

    use libp2p::{PeerId, identity::Keypair};
    use pigeon_crypto::node_keys::{
        NodeInstance, OperatorKey, open_identity_seed, open_node_secret, seal_new_node_secret,
    };
    use pigeon_node_charter::NodeCharter;
    use pigeon_platform::{
        clock::SystemClock,
        data_dir::{private_tempdir, set_permission_bits},
        key_files::permission_bits,
        locked_memory::LockedBytes,
    };
    use pigeon_proto::identity_records::NetworkId;

    use crate::common::{
        WAIT,
        fixture::{Fixture, seed_data_dir},
        peer_of,
    };

    /// The node secret file of the public instance (ADR 0031 section 5.2).
    pub const NODE_SECRET_FILE: &str = "node-secret.public.v1";
    /// The identity seed file of the public instance.
    pub const IDENTITY_FILE: &str = "identity.public.v1";
    /// The lock sidecar of the data directory (ADR 0031 section 5.3 rule 1).
    pub const LOCK_FILE: &str = "node.lock";
    /// Kind byte of the identity seed file.
    pub const KIND_IDENTITY: u8 = 0x01;
    /// Kind byte of the node secret file.
    pub const KIND_NODE_SECRET: u8 = 0x02;
    /// A sealed file of the public instance: 63 + n with n = 0.
    pub const PUBLIC_FILE_LEN: usize = 63;
    /// Where the nonce, the ciphertext and the tag start when n = 0.
    pub const NONCE_AT: usize = 3;
    /// See [`NONCE_AT`].
    pub const CIPHERTEXT_AT: usize = 15;
    /// See [`NONCE_AT`].
    pub const TAG_AT: usize = 47;
    /// The operator key of every test place: the key the fixture identities
    /// are sealed under, so a place starts from a fixture at once.
    pub const OPERATOR_KEY: [u8; 32] = crate::common::OPERATOR_KEY_BYTES;
    /// A second valid operator key.
    pub const OTHER_OPERATOR_KEY: [u8; 32] = counting(0x81);
    /// The listen address of every node under test.
    pub const LISTEN: [&str; 2] = ["--listen", "/ip4/127.0.0.1/tcp/0"];

    /// Bytes `start, start + 1, ..`.
    const fn counting<const N: usize>(start: u8) -> [u8; N] {
        let mut bytes = [0_u8; N];
        let mut index = 0;
        let mut offset = 0_u8;
        while index < N {
            bytes[index] = start.wrapping_add(offset);
            index += 1;
            offset = offset.wrapping_add(1);
        }
        bytes
    }

    /// A private directory (mode `0700`) that holds `keys/operator-key` with
    /// [`OPERATOR_KEY`] (mode `0600`) and the data directory `data`.
    pub struct Place {
        _directory: tempfile::TempDir,
        /// The private directory itself.
        pub root: PathBuf,
        /// The data directory of the node.
        pub data_dir: PathBuf,
        /// The directory of the operator key files, outside the data directory.
        pub key_dir: PathBuf,
        /// The operator key file the node is started with.
        pub key_file: PathBuf,
    }

    impl Place {
        /// A new place with [`OPERATOR_KEY`] in its key file and the fixture
        /// identity A, with its proof, in its data directory: a start listens
        /// at once, where a start without a key grinds a proof for a new key.
        pub fn new() -> Self {
            let place = Self::empty();
            seed_data_dir(&place.data_dir, Fixture::A);
            place
        }

        /// A new place with [`OPERATOR_KEY`] in its key file whose data
        /// directory, `data`, does not exist: the first start makes it.
        pub fn empty() -> Self {
            let directory = private_tempdir().unwrap();
            let root = directory.path().to_owned();
            let key_dir = root.join("keys");
            fs::create_dir(&key_dir).unwrap();
            assert!(set_permission_bits(&key_dir, 0o700).unwrap());
            let key_file = key_dir.join("operator-key");
            write_key_file(&key_file, &OPERATOR_KEY);
            Self {
                _directory: directory,
                data_dir: root.join("data"),
                root,
                key_dir,
                key_file,
            }
        }

        /// The file `name` of the data directory.
        pub fn file(&self, name: &str) -> PathBuf {
            self.data_dir.join(name)
        }

        /// The node on this place with its operator key file, logging at
        /// `info`.
        pub fn node(&self) -> Command {
            node(self, Some(&self.key_file), "info")
        }
    }

    /// Writes `bytes` to `path` and leaves it owner-only (`0600`).
    pub fn write_key_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        assert!(set_permission_bits(path, 0o600).unwrap());
    }

    /// The binary with `--data-dir` of `place`, run from the private root,
    /// with a clean environment (no `PIGEON_*` variable of the host) and
    /// `RUST_LOG=rust_log`; no other argument.
    pub fn bare(place: &Place, rust_log: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pigeon-node"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("PIGEON_") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(&place.root)
            .env_remove("SSLKEYLOGFILE")
            .env("NO_COLOR", "1")
            .env("RUST_LOG", rust_log)
            .arg("--data-dir")
            .arg(&place.data_dir)
            .stdin(Stdio::null());
        command
    }

    /// The serving node on `place` ([`bare`]), listening on the loopback
    /// address, with `--operator-key-file key_file` when given.
    pub fn node(place: &Place, key_file: Option<&Path>, rust_log: &str) -> Command {
        let mut command = bare(place, rust_log);
        if let Some(key_file) = key_file {
            command.arg("--operator-key-file").arg(key_file);
        }
        command.args(LISTEN);
        command
    }

    fn pump(reader: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
        let (lines, received) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(reader).lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        received
    }

    /// Every line a stream still holds once its writer has exited.
    fn drain(lines: &mpsc::Receiver<String>) -> String {
        let mut text = String::new();
        while let Ok(line) = lines.recv_timeout(Duration::from_secs(5)) {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }

    /// A node that reported its listen address. Killed when dropped.
    pub struct Serving {
        child: Child,
        stdout: mpsc::Receiver<String>,
        stderr: mpsc::Receiver<String>,
        /// The `PeerId` of its first `LISTEN` line.
        pub peer: PeerId,
        /// Every line read before the `LISTEN` line was found.
        early_stdout: String,
    }

    /// Starts `command` and waits for its first `LISTEN` line on the loopback
    /// address; a node that exits first fails the test with its stderr.
    pub fn serve(mut command: Command) -> Serving {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start pigeon-node");
        let stdout = pump(child.stdout.take().unwrap());
        let stderr = pump(child.stderr.take().unwrap());
        // Held from here on, so every way out kills and reaps the node.
        let mut node = Serving {
            child,
            stdout,
            stderr,
            peer: PeerId::random(),
            early_stdout: String::new(),
        };
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match node.stdout.recv_timeout(left) {
                Ok(line) => {
                    node.early_stdout.push_str(&line);
                    node.early_stdout.push('\n');
                    if let Some(address) = line.strip_prefix("LISTEN ")
                        && address.contains("127.0.0.1")
                    {
                        node.peer = peer_of(&address.parse().unwrap());
                        return node;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                    "the node exited before it listened; its stderr:\n{}",
                    drain(&node.stderr)
                ),
                Err(mpsc::RecvTimeoutError::Timeout) => break,
            }
        }
        panic!("the node did not report a listen address");
    }

    impl Serving {
        /// Sends `signal` (a name for `kill`, such as `TERM` or `SEGV`), waits
        /// for the exit and returns it with everything the node printed on
        /// stdout and stderr.
        pub fn signal(&mut self, signal: &str) -> (ExitStatus, String) {
            let sent = Command::new("kill")
                .args([&format!("-{signal}"), &self.child.id().to_string()])
                .status()
                .expect("cannot run kill");
            assert!(sent.success(), "kill -{signal} failed");
            let status = self.child.wait().expect("cannot wait for the node");
            let output = format!(
                "{}{}{}",
                self.early_stdout,
                drain(&self.stdout),
                drain(&self.stderr)
            );
            (status, output)
        }

        /// Stops the node with SIGTERM, checks that it exited cleanly and
        /// returns what it printed.
        pub fn stop(&mut self) -> String {
            let (status, output) = self.signal("TERM");
            assert!(status.success(), "the node did not stop cleanly:\n{output}");
            output
        }
    }

    impl Drop for Serving {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Starts the node on `place` with its operator key, waits until it
    /// listens, stops it cleanly and returns its `PeerId`.
    pub fn served_once(place: &Place) -> libp2p::PeerId {
        let mut node = serve(place.node());
        node.stop();
        node.peer
    }

    /// Starts the node on `place`, waits until the sealed file `name` exists in
    /// its data directory and stops it: a start that makes a key does not wait
    /// for the proof of work that follows (ADR 0031 section 5.3 rule 9).
    pub fn made_file(place: &Place, name: &str) {
        made_file_under(place, &place.key_file, name);
    }

    /// As [`made_file`] with the operator key file `key_file`.
    pub fn made_file_under(place: &Place, key_file: &Path, name: &str) {
        let mut child = node(place, Some(key_file), "info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("cannot start pigeon-node");
        let deadline = Instant::now() + WAIT;
        while !place.file(name).exists() {
            assert!(
                Instant::now() < deadline && child.try_wait().unwrap().is_none(),
                "the node made no {name}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// Starts the node on `place` with `extra` at log level `rust_log`, reads its stderr
    /// until a line holds `marker`, kills it and returns everything it printed.
    pub fn log_until(place: &Place, rust_log: &str, extra: &[&str], marker: &str) -> String {
        let mut child = node(place, Some(&place.key_file), rust_log)
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start pigeon-node");
        let stdout = pump(child.stdout.take().unwrap());
        let stderr = pump(child.stderr.take().unwrap());
        let mut log = String::new();
        let deadline = Instant::now() + WAIT;
        let found = loop {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break false;
            };
            match stderr.recv_timeout(left) {
                Ok(line) => {
                    log.push_str(&line);
                    log.push('\n');
                    if line.contains(marker) {
                        break true;
                    }
                }
                Err(_) => break false,
            }
        };
        child.kill().unwrap();
        child.wait().unwrap();
        log.push_str(&drain(&stderr));
        log.push_str(&drain(&stdout));
        assert!(found, "no line with {marker:?} in:\n{log}");
        log
    }

    /// What a node that stopped by itself left: its exit and its output.
    pub struct Refusal {
        /// How the process ended.
        pub status: ExitStatus,
        /// Its whole stdout.
        pub stdout: String,
        /// Its whole stderr.
        pub stderr: String,
    }

    impl Refusal {
        /// The last line of stderr, the reason `pigeon-node:` printed when it
        /// stopped; log lines before it may carry a time.
        pub fn reason(&self) -> &str {
            self.stderr
                .lines()
                .rfind(|line| line.starts_with("pigeon-node"))
                .unwrap_or_else(|| panic!("no reason line in:\n{}", self.stderr))
        }
    }

    /// Runs `command` until it exits by itself. A node that is still running
    /// after [`WAIT`] is killed and the test fails, so a missing refusal
    /// cannot hang the run. Checks that it exited with 1 and printed no
    /// `LISTEN` line.
    pub fn refuse(mut command: Command) -> Refusal {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start pigeon-node");
        let stdout = pump(child.stdout.take().unwrap());
        let stderr = pump(child.stderr.take().unwrap());
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the node did not refuse to start");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let refusal = Refusal {
            status,
            stdout: drain(&stdout),
            stderr: drain(&stderr),
        };
        assert_eq!(refusal.status.code(), Some(1), "{}", refusal.stderr);
        assert!(
            !refusal.stdout.contains("LISTEN"),
            "a refused node listened: {}",
            refusal.stdout
        );
        refusal
    }

    /// One entry of a data directory: its kind, its permission bits and, for a
    /// file, its length and a fingerprint of its bytes.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Entry {
        /// A regular file.
        File { mode: u32, len: usize, bytes: u64 },
        /// A directory.
        Directory { mode: u32 },
        /// A symbolic link and where it points.
        Link { target: PathBuf },
    }

    /// Every entry below `directory`, by relative path; empty when the
    /// directory does not exist.
    pub fn file_set(directory: &Path) -> BTreeMap<PathBuf, Entry> {
        let mut entries = BTreeMap::new();
        if directory.exists() {
            collect(directory, directory, &mut entries);
        }
        entries
    }

    /// Adds every entry below `directory` to `entries`. A name that a serving
    /// node renames or removes during the walk is skipped (`NotFound`); every
    /// other error fails the test.
    fn collect(root: &Path, directory: &Path, entries: &mut BTreeMap<PathBuf, Entry>) {
        let listing = match fs::read_dir(directory) {
            Ok(listing) => listing,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => panic!("cannot list {}: {error}", directory.display()),
        };
        for entry in listing {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            match entry_of(&path) {
                Ok(entry) => {
                    let is_directory = matches!(entry, Entry::Directory { .. });
                    entries.insert(relative, entry);
                    if is_directory {
                        collect(root, &path, entries);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => panic!("cannot read {}: {error}", path.display()),
            }
        }
    }

    /// The [`Entry`] of `path`, links not followed.
    fn entry_of(path: &Path) -> io::Result<Entry> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Ok(Entry::Link {
                target: fs::read_link(path)?,
            });
        }
        let mode = permission_bits(path)?;
        if metadata.is_dir() {
            return Ok(Entry::Directory { mode });
        }
        let bytes = fs::read(path)?;
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        Ok(Entry::File {
            mode,
            len: bytes.len(),
            bytes: hasher.finish(),
        })
    }

    /// A place whose node served once and stopped, changed by `change`, then
    /// started again: the start must refuse and leave every file of the data
    /// directory as it was before that start.
    pub fn refused_after(change: impl FnOnce(&Place)) -> (Place, Refusal) {
        let place = Place::new();
        served_once(&place);
        change(&place);
        let before = file_set(&place.data_dir);
        let refusal = refuse(place.node());
        assert_eq!(
            file_set(&place.data_dir),
            before,
            "a refused start changed the data directory"
        );
        (place, refusal)
    }

    /// Reads the file `name` of the data directory, changes its bytes with
    /// `change` and writes them back in place (same inode, same mode).
    pub fn rewrite(place: &Place, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let path = place.file(name);
        let mut bytes = fs::read(&path).unwrap();
        change(&mut bytes);
        fs::write(&path, bytes).unwrap();
    }

    /// The operator key of `bytes`, as the tests open files with it.
    pub fn operator_key(bytes: &[u8; 32]) -> OperatorKey {
        let mut block = LockedBytes::<32>::zeroed();
        block.bytes_mut().copy_from_slice(bytes);
        OperatorKey::from_file_block(&NodeCharter::mint(), block).expect("a non-zero operator key")
    }

    /// Whether the node secret file of `place` opens in its slot under the
    /// operator key `key`.
    pub fn node_secret_opens(place: &Place, key: &[u8; 32]) -> bool {
        let bytes = fs::read(place.file(NODE_SECRET_FILE)).unwrap();
        open_node_secret(
            &NodeCharter::mint(),
            &operator_key(key),
            &NodeInstance::Public,
            &bytes,
        )
        .is_ok()
    }

    /// The `PeerId` of the Ed25519 key built from the seed that the identity
    /// file of `place` holds under the operator key `key`.
    pub fn peer_of_identity_file(place: &Place, key: &[u8; 32]) -> PeerId {
        let bytes = fs::read(place.file(IDENTITY_FILE)).unwrap();
        let seed = open_identity_seed(
            &NodeCharter::mint(),
            &operator_key(key),
            &NodeInstance::Public,
            &bytes,
        )
        .expect("the identity file opens in its slot");
        seed.with_keypair_bytes(|block| {
            PeerId::from(Keypair::ed25519_from_bytes(block).unwrap().public())
        })
    }

    /// A copy of the identity seed that the identity file of `place` holds,
    /// for the canary only: a test value, made by the node under test.
    pub fn identity_seed_copy(place: &Place) -> [u8; 32] {
        let bytes = fs::read(place.file(IDENTITY_FILE)).unwrap();
        let seed = open_identity_seed(
            &NodeCharter::mint(),
            &operator_key(&OPERATOR_KEY),
            &NodeInstance::Public,
            &bytes,
        )
        .expect("the identity file opens in its slot");
        seed.with_keypair_bytes(|block| *block)
    }

    /// The network id of the private network of these tests (16 bytes).
    pub const PRIVATE_NETWORK_ID: [u8; 16] = counting(0x10);

    /// A node secret file sealed under `key` for the private network
    /// [`PRIVATE_NETWORK_ID`]: `63 + 16` bytes.
    pub fn private_node_secret_file(key: &[u8; 32]) -> Vec<u8> {
        let network = NetworkId::new(PRIVATE_NETWORK_ID.to_vec()).unwrap();
        seal_new_node_secret(
            &NodeCharter::mint(),
            &operator_key(key),
            &NodeInstance::Private(network),
            &SystemClock,
        )
        .expect("a node secret is sealed")
        .as_bytes()
        .to_vec()
    }
}

/// The two sealed files of the public instance.
const BOTH_FILES: [&str; 2] = [NODE_SECRET_FILE, IDENTITY_FILE];

/// The start refuses after `change` to the file `name`, and its reason names
/// that file.
fn refused_for_file(name: &str, change: impl FnOnce(&mut Vec<u8>)) -> fixture::Refusal {
    let (_place, refusal) = refused_after(|place| rewrite(place, name, change));
    assert!(refusal.reason().contains(name), "{}", refusal.stderr);
    refusal
}

// State table, ADR 0031 section 5.3 rule 8.

#[test]
fn a_first_start_seals_the_node_secret_and_the_identity_seed_under_the_operator_key() {
    let place = Place::empty();
    made_file(&place, IDENTITY_FILE);
    for (name, kind) in [
        (NODE_SECRET_FILE, KIND_NODE_SECRET),
        (IDENTITY_FILE, KIND_IDENTITY),
    ] {
        let bytes = fs::read(place.file(name)).unwrap();
        assert_eq!(bytes.len(), PUBLIC_FILE_LEN, "{name}");
        assert_eq!(bytes[..3], [0x01, kind, 0x00], "{name}: version, kind, n");
        assert_eq!(permission_bits(&place.file(name)).unwrap(), 0o600, "{name}");
    }
    assert!(node_secret_opens(&place, &OPERATOR_KEY));
}

#[test]
fn the_peer_id_is_the_same_after_a_restart_and_no_sealed_file_is_rewritten() {
    let place = Place::new();
    let first = served_once(&place);
    let sealed = BOTH_FILES.map(|name| fs::read(place.file(name)).unwrap());
    let second = served_once(&place);
    assert_eq!(first, second);
    assert_eq!(
        BOTH_FILES.map(|name| fs::read(place.file(name)).unwrap()),
        sealed
    );
    assert_eq!(second, peer_of_identity_file(&place, &OPERATOR_KEY));
}

#[test]
fn a_node_secret_without_an_identity_file_makes_a_new_identity_and_keeps_the_secret() {
    let place = Place::new();
    let secret = fs::read(place.file(NODE_SECRET_FILE)).unwrap();
    fs::remove_file(place.file(IDENTITY_FILE)).unwrap();
    made_file(&place, IDENTITY_FILE);
    assert_eq!(fs::read(place.file(NODE_SECRET_FILE)).unwrap(), secret);
    assert_ne!(
        peer_of_identity_file(&place, &OPERATOR_KEY),
        Fixture::A.peer_id(),
        "a new identity file is a new key"
    );
}

#[test]
fn an_identity_file_without_a_node_secret_refuses_the_start() {
    let (place, refusal) = refused_after(|place| {
        fs::remove_file(place.file(NODE_SECRET_FILE)).unwrap();
    });
    assert!(!place.file(NODE_SECRET_FILE).exists());
    assert!(
        refusal.reason().contains(NODE_SECRET_FILE),
        "{}",
        refusal.stderr
    );
}

#[test]
fn a_node_secret_that_does_not_open_refuses_the_start_without_an_identity_file() {
    let (place, refusal) = refused_after(|place| {
        fs::remove_file(place.file(IDENTITY_FILE)).unwrap();
        rewrite(place, NODE_SECRET_FILE, |bytes| bytes[TAG_AT] ^= 0x01);
    });
    assert!(!place.file(IDENTITY_FILE).exists(), "no identity made");
    assert!(
        refusal.reason().contains(NODE_SECRET_FILE),
        "{}",
        refusal.stderr
    );
}

#[test]
fn an_identity_file_that_does_not_open_refuses_the_start_beside_a_good_node_secret() {
    refused_for_file(IDENTITY_FILE, |bytes| bytes[TAG_AT] ^= 0x01);
}

#[test]
fn a_leftover_temporary_file_is_never_read_as_a_key_and_is_removed() {
    let place = Place::new();
    let identity = fs::read(place.file(IDENTITY_FILE)).unwrap();
    fs::remove_file(place.file(IDENTITY_FILE)).unwrap();
    let leftover = place.file(&format!("{IDENTITY_FILE}.tmp-7"));
    fixture::write_key_file(&leftover, &identity);
    made_file(&place, IDENTITY_FILE);
    assert_ne!(
        peer_of_identity_file(&place, &OPERATOR_KEY),
        Fixture::A.peer_id(),
        "the leftover was taken as the identity"
    );
    assert!(!leftover.exists(), "the leftover was not removed");
}

// Restart, ADR 0031 section 5.6 item 4.

#[test]
fn a_start_with_another_operator_key_refuses_and_the_right_key_still_serves() {
    let (place, refusal) = refused_after(|place| {
        fixture::write_key_file(&place.key_file, &OTHER_OPERATOR_KEY);
    });
    assert!(
        refusal.reason().contains(NODE_SECRET_FILE),
        "{}",
        refusal.stderr
    );
    let first = peer_of_identity_file(&place, &OPERATOR_KEY);
    fixture::write_key_file(&place.key_file, &OPERATOR_KEY);
    assert_eq!(served_once(&place), first);
}

// A sealed file that does not open, ADR 0031 section 5.3 rule 4.

#[test]
fn a_changed_nonce_byte_refuses_the_start() {
    for name in BOTH_FILES {
        refused_for_file(name, |bytes| bytes[NONCE_AT] ^= 0x01);
    }
}

#[test]
fn a_changed_ciphertext_byte_refuses_the_start() {
    for name in BOTH_FILES {
        refused_for_file(name, |bytes| bytes[CIPHERTEXT_AT + 31] ^= 0x80);
    }
}

#[test]
fn a_changed_tag_byte_refuses_the_start() {
    for name in BOTH_FILES {
        refused_for_file(name, |bytes| bytes[TAG_AT + 15] ^= 0x01);
    }
}

#[test]
fn an_identity_file_whose_kind_byte_was_edited_to_the_node_secret_slot_fails_the_tag() {
    let (_place, refusal) = refused_after(|place| {
        let mut identity = fs::read(place.file(IDENTITY_FILE)).unwrap();
        identity[1] = KIND_NODE_SECRET;
        fs::write(place.file(NODE_SECRET_FILE), identity).unwrap();
    });
    assert!(
        refusal.reason().contains(NODE_SECRET_FILE),
        "{}",
        refusal.stderr
    );
}

#[test]
fn a_private_network_file_whose_header_was_edited_to_the_public_slot_fails_the_tag() {
    let (_place, refusal) = refused_after(|place| {
        let private = private_node_secret_file(&OPERATOR_KEY);
        let mut public = vec![0x01, KIND_NODE_SECRET, 0x00];
        public.extend_from_slice(&private[3 + fixture::PRIVATE_NETWORK_ID.len()..]);
        assert_eq!(public.len(), PUBLIC_FILE_LEN);
        fs::write(place.file(NODE_SECRET_FILE), public).unwrap();
    });
    assert!(
        refusal.reason().contains(NODE_SECRET_FILE),
        "{}",
        refusal.stderr
    );
}

// A malformed sealed file, ADR 0031 section 5.2.

#[test]
fn a_sealed_file_of_version_0_or_2_refuses_the_start() {
    for version in [0x00, 0x02] {
        for name in BOTH_FILES {
            refused_for_file(name, |bytes| bytes[0] = version);
        }
    }
}

#[test]
fn a_sealed_file_of_an_unknown_kind_refuses_the_start() {
    for kind in [0x00, 0x05, 0xff] {
        refused_for_file(IDENTITY_FILE, |bytes| bytes[1] = kind);
    }
}

#[test]
fn a_sealed_file_of_the_reserved_kind_0x04_refuses_the_start() {
    for name in BOTH_FILES {
        refused_for_file(name, |bytes| bytes[1] = 0x04);
    }
}

#[test]
fn a_sealed_file_whose_network_id_length_differs_from_the_slot_refuses_the_start() {
    // n = 1 with one network id byte: 64 bytes, a valid shape for another slot.
    for name in BOTH_FILES {
        refused_for_file(name, |bytes| {
            bytes[2] = 0x01;
            bytes.insert(3, 0x10);
        });
    }
}

#[test]
fn a_sealed_file_one_byte_short_or_with_a_trailing_byte_refuses_the_start() {
    for name in BOTH_FILES {
        refused_for_file(name, |bytes| {
            bytes.pop();
        });
        refused_for_file(name, |bytes| bytes.push(0x00));
    }
}

#[test]
fn an_empty_or_an_overlong_sealed_file_refuses_the_start() {
    for name in BOTH_FILES {
        refused_for_file(name, Vec::clear);
        refused_for_file(name, |bytes| bytes.resize(320, 0x5a));
    }
}

// A file in the slot of another kind or network: refused before any AEAD work.

/// The reason of a start whose node secret slot holds a file made by
/// `make_file` from the place, after the node served once, with the path of
/// the temporary place written as `<root>` so two places compare.
fn reason_with_node_secret_slot(make_file: impl FnOnce(&Place) -> Vec<u8>) -> String {
    let (place, refusal) = refused_after(|place| {
        let bytes = make_file(place);
        fs::write(place.file(NODE_SECRET_FILE), bytes).unwrap();
    });
    let reason = refusal.reason();
    assert!(reason.contains(NODE_SECRET_FILE), "{}", refusal.stderr);
    let root = fs::canonicalize(&place.root).unwrap();
    reason
        .replace(&root.display().to_string(), "<root>")
        .replace(&place.root.display().to_string(), "<root>")
}

/// The identity file a node makes on a new place under `key`.
fn identity_file_under(key: &[u8; 32]) -> Vec<u8> {
    let place = Place::empty();
    fixture::write_key_file(&place.key_file, key);
    made_file(&place, IDENTITY_FILE);
    fs::read(place.file(IDENTITY_FILE)).unwrap()
}

#[test]
fn an_identity_file_in_the_node_secret_slot_is_refused_before_the_tag_is_checked() {
    let own_key =
        reason_with_node_secret_slot(|place| fs::read(place.file(IDENTITY_FILE)).unwrap());
    let other_key = reason_with_node_secret_slot(|_| identity_file_under(&OTHER_OPERATOR_KEY));
    let tag = reason_with_node_secret_slot(|place| {
        let mut bytes = fs::read(place.file(NODE_SECRET_FILE)).unwrap();
        bytes[TAG_AT] ^= 0x01;
        bytes
    });
    assert_eq!(own_key, other_key, "the answer must not depend on the key");
    assert_ne!(own_key, tag, "a kind mismatch is not a tag failure");
}

#[test]
fn a_node_secret_file_in_the_identity_slot_is_refused() {
    let (_place, refusal) = refused_after(|place| {
        fs::copy(place.file(NODE_SECRET_FILE), place.file(IDENTITY_FILE)).unwrap();
    });
    assert!(
        refusal.reason().contains(IDENTITY_FILE),
        "{}",
        refusal.stderr
    );
}

#[test]
fn a_private_network_file_in_the_public_slot_is_refused_before_the_tag_is_checked() {
    let own_key = reason_with_node_secret_slot(|_| private_node_secret_file(&OPERATOR_KEY));
    let other_key = reason_with_node_secret_slot(|_| private_node_secret_file(&OTHER_OPERATOR_KEY));
    let tag = reason_with_node_secret_slot(|place| {
        let mut bytes = fs::read(place.file(NODE_SECRET_FILE)).unwrap();
        bytes[TAG_AT] ^= 0x01;
        bytes
    });
    assert_eq!(own_key, other_key, "the answer must not depend on the key");
    assert_ne!(own_key, tag, "a network mismatch is not a tag failure");
}

// A sealed file that cannot be read: never taken as absent.

#[test]
fn a_dangling_link_at_the_identity_slot_refuses_the_start_and_makes_no_identity() {
    let (place, _refusal) = refused_after(|place| {
        fs::remove_file(place.file(IDENTITY_FILE)).unwrap();
        std::os::unix::fs::symlink(place.root.join("nowhere"), place.file(IDENTITY_FILE)).unwrap();
    });
    assert!(
        !place.root.join("nowhere").exists(),
        "nothing made through the link"
    );
}

#[test]
fn a_link_to_a_good_sealed_file_refuses_the_start() {
    refused_after(|place| {
        let moved = place.root.join("identity-elsewhere");
        fs::rename(place.file(IDENTITY_FILE), &moved).unwrap();
        std::os::unix::fs::symlink(&moved, place.file(IDENTITY_FILE)).unwrap();
    });
}

#[test]
fn a_directory_at_the_identity_slot_refuses_the_start() {
    refused_after(|place| {
        fs::remove_file(place.file(IDENTITY_FILE)).unwrap();
        fs::create_dir(place.file(IDENTITY_FILE)).unwrap();
        assert!(set_permission_bits(&place.file(IDENTITY_FILE), 0o700).unwrap());
    });
}

#[test]
fn a_sealed_file_open_to_the_group_or_others_refuses_the_start() {
    for mode in [0o640, 0o604] {
        for name in BOTH_FILES {
            let (_place, refusal) = refused_after(|place| {
                assert!(set_permission_bits(&place.file(name), mode).unwrap());
            });
            assert!(refusal.reason().contains(name), "{}", refusal.stderr);
        }
    }
}

#[test]
fn a_sealed_file_with_a_second_name_refuses_the_start() {
    for name in BOTH_FILES {
        refused_after(|place| {
            fs::hard_link(place.file(name), place.root.join("second-name")).unwrap();
        });
    }
}

// One process per data directory, ADR 0031 section 5.3 rule 1.

#[test]
fn a_data_directory_locked_by_another_process_refuses_the_start() {
    let (_place, refusal) = refused_after(|place| {
        // The lock lives as long as the test: leaked on purpose, released at
        // the exit of this test process.
        std::mem::forget(prepare_locked(&place.data_dir).unwrap());
    });
    assert!(refusal.reason().contains("in use"), "{}", refusal.stderr);
}

#[test]
fn the_lock_of_a_serving_node_refuses_a_second_node_on_the_same_data_directory() {
    let place = Place::new();
    let _serving = fixture::serve(place.node());
    let before = file_set(&place.data_dir);
    let refusal = refuse(place.node());
    assert!(refusal.reason().contains("in use"), "{}", refusal.stderr);
    // The serving node writes its stores and status meanwhile: only the
    // sealed files and the lock sidecar are compared.
    let after = file_set(&place.data_dir);
    for name in [NODE_SECRET_FILE, IDENTITY_FILE, fixture::LOCK_FILE] {
        let name = std::path::Path::new(name);
        assert!(before.contains_key(name), "{}", name.display());
        assert_eq!(after.get(name), before.get(name));
    }
}
