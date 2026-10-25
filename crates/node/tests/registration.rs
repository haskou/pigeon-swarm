// SPDX-License-Identifier: AGPL-3.0-only
//! Registration of ADR 0021 section 2.3 and the end of the v0 registry
//! (PS-498), with real keys, real signatures and real database files.
//!
//! The rules themselves are unit tests in `registry/tests.rs`,
//! `registration/tests.rs` and `store/sqlite/registry*`; here the pieces meet:
//! a record as wire bytes reaches the database file and survives a restart,
//! the `pigeon-node` binary steps a v0 database to schema 3 and says so once,
//! and a `/pigeon/mailbox/0` `Register` over the network registers nobody.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{fmt::Write as _, num::NonZeroU64, path::Path, sync::Arc};

use clap::Parser as _;
use common::{NodeProcess, TestClient, WAIT, random_mailbox};
use pigeon_crypto::{
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
};
use pigeon_node::{
    auth::DenyAll,
    config::Config,
    node::{Node, NodeEvent},
    registration::{AdmissionPolicy, RegisterDecision, RegistrationService},
    registry::{MailboxRegistry as _, StoredFloor},
    store::{MailboxStore as _, SqliteMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::{ErrorCode, MailboxId, Register, Request, Response},
    mailbox_v1::RegistrationRecord,
};
use rusqlite::Connection;
use tokio::sync::{mpsc, oneshot};

const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 100,
};
const DB_FILE: &str = "mailboxes.db";

fn admission(max_mailboxes: u64) -> AdmissionPolicy {
    AdmissionPolicy::Open {
        max_mailboxes: NonZeroU64::new(max_mailboxes).unwrap(),
    }
}

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(1_800_000_000)
}

fn write_public_key() -> MailboxWritePublicKey {
    MailboxWriteKey::generate(None, &clock())
        .unwrap()
        .public_key()
        .unwrap()
}

/// The record as a client sends it: wire bytes, decoded by the node's wire layer.
fn sent(record: &MailboxRegistration) -> RegistrationRecord {
    let on_the_wire = RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    };
    RegistrationRecord::decode(&on_the_wire.encode()).unwrap()
}

#[test]
fn a_record_sent_as_wire_bytes_reaches_the_database_file_and_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let mailbox_key = MailboxKey::generate(None, &clock()).unwrap();
    let mailbox_id = mailbox_key.public_key().unwrap().mailbox_id();
    let first = MailboxRegistration::sign(&mailbox_key, 1, &write_public_key()).unwrap();
    {
        let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        let service = RegistrationService::new(store.clone(), admission(4));
        assert_eq!(
            service.register(&sent(&first)),
            RegisterDecision::Registered
        );
        assert_eq!(store.registration(&mailbox_id).unwrap(), Some(first));
    }

    // A restart finds it, and a second handle on the same file sees the same floor.
    let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    let other_handle = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    let service = RegistrationService::new(store.clone(), admission(4));
    assert_eq!(store.registration(&mailbox_id).unwrap(), Some(first));
    assert_eq!(
        service.register(&sent(&first)),
        RegisterDecision::AlreadyRegistered
    );

    // The owner rotates the write key with the next version; the old record,
    // its own bytes included, is below the floor from then on.
    let second = MailboxRegistration::sign(&mailbox_key, 2, &write_public_key()).unwrap();
    assert_eq!(
        service.register(&sent(&second)),
        RegisterDecision::Registered
    );
    assert_eq!(
        other_handle.registration(&mailbox_id).unwrap(),
        Some(second)
    );
    assert_eq!(service.register(&sent(&first)), RegisterDecision::Denied);
}

#[test]
fn a_tombstone_in_the_file_refuses_the_removed_record_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let mailbox_key = MailboxKey::generate(None, &clock()).unwrap();
    let mailbox_id = mailbox_key.public_key().unwrap().mailbox_id();
    let original = MailboxRegistration::sign(&mailbox_key, 4, &write_public_key()).unwrap();
    {
        let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        let service = RegistrationService::new(store.clone(), admission(4));
        assert_eq!(
            service.register(&sent(&original)),
            RegisterDecision::Registered
        );
        assert!(store.remove(&mailbox_id).unwrap());
    }

    let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    assert_eq!(
        store.floor(&mailbox_id).unwrap(),
        StoredFloor::Tombstone { highest_version: 4 }
    );
    let service = RegistrationService::new(store.clone(), admission(4));
    // The original bytes at the tombstone's version are refused: the owner
    // rotates to version + 1.
    assert_eq!(service.register(&sent(&original)), RegisterDecision::Denied);
    let next = MailboxRegistration::sign(&mailbox_key, 5, &write_public_key()).unwrap();
    assert_eq!(service.register(&sent(&next)), RegisterDecision::Registered);
}

/// Turns the database at `path` into one that `/pigeon/mailbox/0` left: blobs
/// without a write proof, a `mailbox_keys` table with a device-key row, schema 0.
fn make_v0_database(path: &Path, registered: &MailboxId, unregistered: &MailboxId) {
    drop(SqliteMailboxStore::open(path, LIMITS).unwrap());
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "DROP TABLE mailbox_registrations;
         DROP TABLE mailbox_tombstones;
         DROP TABLE blobs;
         CREATE TABLE blobs (
             seq        INTEGER PRIMARY KEY AUTOINCREMENT,
             mailbox_id BLOB NOT NULL,
             len        INTEGER NOT NULL,
             blob       BLOB NOT NULL
         );
         CREATE TABLE mailbox_keys (
             mailbox_id BLOB PRIMARY KEY,
             public_key BLOB NOT NULL
         ) WITHOUT ROWID;
         PRAGMA user_version = 0;",
    )
    .unwrap();
    for (mailbox, blob) in [
        (registered, &b"a blob of a v0 mailbox"[..]),
        (unregistered, &b"a blob nobody registered"[..]),
    ] {
        conn.execute(
            "INSERT INTO blobs (mailbox_id, len, blob) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                mailbox.as_bytes().as_slice(),
                i64::try_from(blob.len()).unwrap(),
                blob
            ],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO mailbox_keys (mailbox_id, public_key) VALUES (?1, ?2)",
        rusqlite::params![registered.as_bytes().as_slice(), [5_u8; 33].as_slice()],
    )
    .unwrap();
}

#[test]
fn a_node_started_on_a_v0_database_drops_the_v0_registry_and_says_so_once() {
    let dir = tempfile::tempdir().unwrap();
    let (registered, unregistered) = (random_mailbox(), random_mailbox());
    make_v0_database(&dir.path().join(DB_FILE), &registered, &unregistered);

    // First start: the step is logged once at warn level, with counts only.
    let mut node = NodeProcess::spawn(dir.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    node.wait_log(&[
        "WARN",
        "dropped the v0 mailbox registry",
        "registrations=1",
        "blobs=2",
    ]);
    let _ = node.listen_addr("/tcp/");
    let (_, rest) = node.stop_and_collect_output();
    assert!(
        !rest.contains("dropped the v0 mailbox registry"),
        "logged twice: {rest}"
    );
    for id in [registered, unregistered] {
        let hex = id.as_bytes()[..8]
            .iter()
            .fold(String::new(), |mut text, byte| {
                let _ = write!(text, "{byte:02x}");
                text
            });
        assert!(!rest.contains(&hex), "a mailbox id in the log: {rest}");
    }

    // The registry is gone, and so is every blob stored without a write proof.
    let store = SqliteMailboxStore::open(&dir.path().join(DB_FILE), LIMITS).unwrap();
    assert_eq!(store.mailbox_count().unwrap(), 0);
    assert_eq!(store.blob_count(&registered).unwrap(), 0);
    assert_eq!(store.blob_count(&unregistered).unwrap(), 0);
    drop(store);

    // Second start: schema 3, nothing to say.
    let mut node = NodeProcess::spawn(dir.path(), &["--listen", "/ip4/127.0.0.1/tcp/0"]);
    let _ = node.listen_addr("/tcp/");
    let (_, output) = node.stop_and_collect_output();
    assert!(
        !output.contains("dropped the v0 mailbox registry"),
        "logged again: {output}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v0_register_over_the_network_is_denied_and_registers_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config::try_parse_from([
        "pigeon-node",
        "--listen",
        "/ip4/127.0.0.1/tcp/0",
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "4",
    ])
    .unwrap();
    config.validate().unwrap();
    let store = Arc::new(SqliteMailboxStore::open(&dir.path().join(DB_FILE), LIMITS).unwrap());
    let node = Node::new(&config, store.clone(), Arc::new(DenyAll)).unwrap();
    let (events, mut report) = mpsc::unbounded_channel();
    let (_stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(node.run(
        async move {
            let _ = stopped.await;
        },
        events,
    ));
    let addr = loop {
        if let NodeEvent::Listening(addr) = tokio::time::timeout(WAIT, report.recv())
            .await
            .unwrap()
            .unwrap()
        {
            break addr;
        }
    };

    let mailbox = random_mailbox();
    let mut client = TestClient::new();
    let peer = client.connect(&addr).await;
    // An open node, a well-formed v0 request: still denied, whatever it carries.
    let register = Request::Register(Register {
        mailbox_id: mailbox,
        public_key: [0x05; 33],
        proof: vec![0x5A; 64],
        challenge_nonce: ChallengeNonce::new([0x42; 32]),
    });
    assert_eq!(
        client.request(peer, register).await.unwrap(),
        Response::Error(ErrorCode::Denied)
    );
    assert_eq!(store.mailbox_count().unwrap(), 0);
}
