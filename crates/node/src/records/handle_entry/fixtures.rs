// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the handle store tests: real accounts, real dual-signed records
//! (`pigeon-crypto` signer, no doubles), and a store on one real `SQLite` file
//! with a clock the test moves.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::directory::NodeGate;
use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::handle_entry::HandleEntryDraft;
use pigeon_crypto::mothers::{self, Account};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::NetworkId;
use rusqlite::{Connection, params};

use super::rows::kind_code;
use super::{
    DEFAULT_RECORDS_PER_ACCOUNT, DEFAULT_SHARE_PERCENT, HandleConfig, HandlePublish,
    HandlePublishOutcome, HandleSettings, HandleStore as _, HandleStoreSetup, SqliteHandleStore,
};
use crate::records::identity_doc::{IdentityAdmission, SqliteIdentityDocStore};
use crate::records::verification_gate::roomy_gate_for_tests;

/// The node's clock in these tests, Unix seconds.
pub(super) const NOW: u64 = 1_800_000_000;
/// The network of every record.
pub(super) const NETWORK: &[u8] = b"net";

/// Test account A.
pub(super) fn alice() -> Account {
    Account::of(mothers::provisioning_a())
}

/// Test account B.
pub(super) fn bob() -> Account {
    Account::of(mothers::provisioning_b())
}

/// The one network id of the tests.
pub(super) fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).expect("network id")
}

/// A canonical name.
pub(super) fn name(text: &str) -> HandleName {
    HandleName::from_canonical(text.as_bytes()).expect("canonical name")
}

/// One version of an account under a name: the record signed for each of its two keys, and the
/// keys. The two records differ, because each names the index it is for.
pub(super) struct Entry {
    full_handle_record: Vec<u8>,
    name_record: Vec<u8>,
    pub(super) full_handle_key: [u8; 32],
    pub(super) name_key: [u8; 32],
}

impl Entry {
    /// The record signed for the key of `kind`.
    pub(super) fn bytes(&self, kind: IndexKind) -> &[u8] {
        match kind {
            IndexKind::FullHandle => &self.full_handle_record,
            IndexKind::Name => &self.name_record,
        }
    }

    /// The key of `kind`.
    pub(super) const fn key(&self, kind: IndexKind) -> [u8; 32] {
        match kind {
            IndexKind::FullHandle => self.full_handle_key,
            IndexKind::Name => self.name_key,
        }
    }
}

/// The two records of `account` for `text`, published at `at`, in the network of
/// the fixtures.
pub(super) fn entry(
    account: &Account,
    kind: HandleKind,
    text: &str,
    version: u64,
    at: u64,
) -> Entry {
    entry_in(&network(), account, kind, text, version, at)
}

/// The two records of `account` for `text` in `network_id`, published at `at`.
pub(super) fn entry_in(
    network_id: &NetworkId,
    account: &Account,
    kind: HandleKind,
    text: &str,
    version: u64,
    at: u64,
) -> Entry {
    let handle = name(text);
    let signed_for = |index| {
        account
            .signer()
            .handle_entry(&HandleEntryDraft {
                kind,
                index,
                name: &handle,
                network_id,
                version,
                clock_now: at,
                supersedes: None,
            })
            .expect("signed")
    };
    let suffix = HandleSuffix::of(account.keys().account_id());
    Entry {
        full_handle_record: signed_for(IndexKind::FullHandle),
        name_record: signed_for(IndexKind::Name),
        full_handle_key: *HandleIndexKey::full_handle(&handle, &suffix).as_bytes(),
        name_key: *HandleIndexKey::name(&handle).as_bytes(),
    }
}

/// A configuration whose share is exactly the room of one account at the floor:
/// 184 records of 7 646 bytes, which is 1 percent of the quota below.
pub(super) fn share_floor_config() -> HandleConfig {
    HandleConfig::new(
        HandleSettings {
            max_clock_skew_secs: 300,
            full_handle_key_accounts: 8,
            name_key_accounts: 32,
            records_per_account: 184,
            share_percent: 1,
        },
        140_686_400,
        pigeon_proto::directory::handle_limits::DEFAULT_RESERVED_HANDLE_NAMES,
    )
    .expect("the floor is accepted")
}

/// The default configuration of a node.
pub(super) fn default_config() -> HandleConfig {
    HandleConfig::standard().expect("defaults")
}

/// The default configuration with `names` as the whole list of reserved names.
pub(super) fn config_reserving(names: &[&str]) -> HandleConfig {
    HandleConfig::new(
        HandleSettings {
            max_clock_skew_secs: 300,
            full_handle_key_accounts: 8,
            name_key_accounts: 32,
            records_per_account: DEFAULT_RECORDS_PER_ACCOUNT,
            share_percent: DEFAULT_SHARE_PERCENT,
        },
        crate::config::DEFAULT_MAX_TOTAL_BYTES,
        names.iter().copied(),
    )
    .expect("canonical names")
}

/// The handle store on the file at `path`, as a node opens it.
fn open_store(
    path: &Path,
    admission: &IdentityAdmission,
    config: HandleConfig,
    clock: &Arc<ManualClock>,
    gate: &NodeGate,
) -> SqliteHandleStore {
    SqliteHandleStore::open(
        path,
        admission.clone(),
        HandleStoreSetup {
            config,
            clock: clock.clone(),
        },
        gate.clone(),
    )
    .expect("store")
}

/// How long a test may hold its node before the guard of the node ends the process.
const HUNG_TEST_LIMIT: Duration = Duration::from_secs(60);

/// A guard that bounds the life of a node. A loop that does not end (a store call that
/// never returns) would keep the test until the runner kills it, and a killed process
/// leaves its directory behind. After [`HUNG_TEST_LIMIT`] the guard deletes the
/// directory and ends the process with a failure, so a hung test is a failed test that
/// leaves nothing. Dropping the node (the test ended, or unwound) stands the guard down.
struct HungTestGuard(Arc<AtomicBool>);

impl HungTestGuard {
    /// A guard over `directory` that runs `then` after `limit`, once the directory is gone.
    fn over(directory: PathBuf, limit: Duration, then: impl FnOnce() + Send + 'static) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let watched = done.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + limit;
            while Instant::now() < deadline {
                if watched.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = std::fs::remove_dir_all(&directory);
            then();
        });
        Self(done)
    }
}

impl Drop for HungTestGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A node: the handle store (and a way to the other stores) on one fresh file.
pub(super) struct Node {
    pub(super) store: SqliteHandleStore,
    pub(super) clock: Arc<ManualClock>,
    pub(super) path: PathBuf,
    pub(super) gate: NodeGate,
    admission: IdentityAdmission,
    _guard: HungTestGuard,
    _files: tempfile::TempDir,
}

impl Node {
    /// A node that takes up to `max_identities` identities in network `net`.
    pub(super) fn open(max_identities: u64) -> Self {
        Self::with(
            crate::records::fixtures::open_admission(max_identities, &["net"]),
            default_config(),
        )
    }

    /// A node with `admission` and `config`.
    pub(super) fn with(admission: IdentityAdmission, config: HandleConfig) -> Self {
        Self::with_gate(admission, config, roomy_gate_for_tests())
    }

    /// A node with `admission`, `config` and the verification `gate`.
    pub(super) fn with_gate(
        admission: IdentityAdmission,
        config: HandleConfig,
        gate: NodeGate,
    ) -> Self {
        let files = tempfile::tempdir().expect("temporary directory");
        let path = files.path().join("directory.db");
        let clock = Arc::new(ManualClock::at_unix_secs(NOW));
        let store = open_store(&path, &admission, config, &clock, &gate);
        let guard = HungTestGuard::over(files.path().to_path_buf(), HUNG_TEST_LIMIT, || {
            eprintln!("a test held its node for over {HUNG_TEST_LIMIT:?}: it is hung");
            std::process::exit(1);
        });
        Self {
            store,
            clock,
            path,
            gate,
            admission,
            _guard: guard,
            _files: files,
        }
    }

    /// The same node restarted with `admission` and `config`: its file and its clock stay.
    pub(super) fn restarted(self, admission: IdentityAdmission, config: HandleConfig) -> Self {
        drop(self.store);
        Self {
            store: open_store(&self.path, &admission, config, &self.clock, &self.gate),
            admission,
            ..self
        }
    }

    /// Publishes the record of `entry` that is signed for `kind`, under its key.
    pub(super) fn publish(&self, kind: IndexKind, entry: &Entry) -> HandlePublishOutcome {
        self.publish_under(kind, entry.key(kind), entry.bytes(kind))
    }

    /// Publishes the record of `entry` that is signed for `signed_for` under the right key of
    /// `sent_under`: what anyone who read the record can send.
    pub(super) fn publish_copy(
        &self,
        signed_for: IndexKind,
        sent_under: IndexKind,
        entry: &Entry,
    ) -> HandlePublishOutcome {
        self.publish_under(sent_under, entry.key(sent_under), entry.bytes(signed_for))
    }

    /// As [`Node::publish`], in `network_id`.
    pub(super) fn publish_in(
        &self,
        network_id: &NetworkId,
        kind: IndexKind,
        entry: &Entry,
    ) -> HandlePublishOutcome {
        self.store
            .publish(&HandlePublish {
                index_kind: kind,
                network_id,
                index_key: entry.key(kind),
                record: entry.bytes(kind),
            })
            .expect("store answers")
    }

    /// Publishes `bytes` under `key` of `kind`, as a client does.
    pub(super) fn publish_under(
        &self,
        kind: IndexKind,
        key: [u8; 32],
        bytes: &[u8],
    ) -> HandlePublishOutcome {
        self.store
            .publish(&HandlePublish {
                index_kind: kind,
                network_id: &network(),
                index_key: key,
                record: bytes,
            })
            .expect("store answers")
    }

    /// The `IdentityDoc` store of the same node, on the same file and under the
    /// same admission policy (one handle only, as the store requires).
    pub(super) fn docs(&self) -> SqliteIdentityDocStore {
        SqliteIdentityDocStore::open_with_admission(
            &self.path,
            self.admission.clone(),
            self.gate.clone(),
        )
        .expect("identity doc store")
    }

    /// Moves the node's clock forward.
    pub(super) fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// A direct connection to the file, to look at rows and to put in rows that
    /// no publication can write (a key that grinding would fill).
    pub(super) fn raw(&self) -> Connection {
        let connection = Connection::open(&self.path).expect("open");
        connection
            .busy_timeout(Duration::from_secs(5))
            .expect("timeout");
        connection
    }

    /// Puts `count` rows of other accounts under `key` of `kind`, published at
    /// `at`, past every check: what a key already holds when it is full.
    pub(super) fn fill(&self, kind: IndexKind, key: &[u8; 32], count: u8, at: u64) {
        let connection = self.raw();
        for index in 1..=count {
            connection
                .execute(
                    "INSERT INTO handle_records
                        (network_id, index_kind, index_key, account_id, published_at, record)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        NETWORK,
                        kind_code(kind),
                        key.as_slice(),
                        [index; 32].as_slice(),
                        i64::try_from(at).expect("fits"),
                        b"filler".as_slice()
                    ],
                )
                .expect("filler row");
        }
    }

    /// Puts `count` rows of `account` under keys of its own, past every check:
    /// the records an account holds when it is at its bound.
    pub(super) fn fill_account(&self, account: &Account, count: u32, at: u64) {
        let connection = self.raw();
        for index in 0..count {
            let mut key = [0xee; 32];
            key[..4].copy_from_slice(&index.to_be_bytes());
            connection
                .execute(
                    "INSERT INTO handle_records
                        (network_id, index_kind, index_key, account_id, published_at, record)
                     VALUES (?1, 2, ?2, ?3, ?4, ?5)",
                    params![
                        NETWORK,
                        key.as_slice(),
                        account.account_id_bytes().as_slice(),
                        i64::try_from(at).expect("fits"),
                        b"filler".as_slice()
                    ],
                )
                .expect("filler row");
        }
    }

    /// Puts one row of another account under `key` of `kind` whose record is
    /// `size` bytes: what the network holds when the share is nearly used.
    pub(super) fn fill_bytes(&self, kind: IndexKind, key: &[u8; 32], size: usize, at: u64) {
        self.raw()
            .execute(
                "INSERT INTO handle_records
                    (network_id, index_kind, index_key, account_id, published_at, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    NETWORK,
                    kind_code(kind),
                    key.as_slice(),
                    [0xcc_u8; 32].as_slice(),
                    i64::try_from(at).expect("fits"),
                    vec![0_u8; size].as_slice()
                ],
            )
            .expect("filler row");
    }

    /// How many rows the table holds for `account`.
    pub(super) fn rows_of(&self, account: &Account) -> i64 {
        self.raw()
            .query_row(
                "SELECT count(*) FROM handle_records WHERE account_id = ?1",
                [account.account_id_bytes().as_slice()],
                |row| row.get(0),
            )
            .expect("count")
    }
}

#[cfg(test)]
mod hung_test_guard_tests {
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn a_node_held_past_the_limit_loses_its_directory_and_the_guard_acts() {
        let files = tempfile::tempdir().expect("temporary directory");
        let marker = files.path().join("directory.db");
        std::fs::write(&marker, b"rows").expect("write");
        let (acted, hears) = mpsc::channel();
        let _guard = HungTestGuard::over(
            files.path().to_path_buf(),
            Duration::from_millis(200),
            move || acted.send(()).expect("test is listening"),
        );
        hears
            .recv_timeout(Duration::from_secs(20))
            .expect("the guard acted after the limit");
        assert!(
            !marker.exists(),
            "the directory is gone when the guard acts"
        );
    }

    #[test]
    fn a_node_dropped_before_the_limit_is_left_alone() {
        let files = tempfile::tempdir().expect("temporary directory");
        let marker = files.path().join("directory.db");
        std::fs::write(&marker, b"rows").expect("write");
        let (acted, hears) = mpsc::channel();
        let guard = HungTestGuard::over(
            files.path().to_path_buf(),
            Duration::from_millis(300),
            move || {
                let _ = acted.send(());
            },
        );
        drop(guard);
        // Past the limit, and a margin for the watcher to wake and look.
        assert!(hears.recv_timeout(Duration::from_millis(900)).is_err());
        assert!(marker.exists());
    }
}
