// SPDX-License-Identifier: AGPL-3.0-only
//! Registration of ADR 0021 section 2.3 and the end of the v0 registry
//! (PS-498), with real keys, real signatures and real database files.
//!
//! The rules themselves are unit tests in `registry/tests.rs`,
//! `registration/tests.rs` and `store/sqlite/registry*`; here the pieces meet:
//! a record as wire bytes reaches the database file and survives a restart,
//! and the `pigeon-node` binary steps a v0 database to schema 3 and says so
//! once.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{fmt::Write as _, num::NonZeroU64, path::Path, sync::Arc};

use common::{NodeProcess, mailbox_owner::seed_blob, random_mailbox};
use pigeon_crypto::{
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
};
use pigeon_node::{
    registration::{AdmissionPolicy, RegisterDecision, RegistrationService},
    registry::{MailboxRegistry as _, RegisterOutcome, StoredFloor},
    store::{MIN_MAILBOX_BYTES, MailboxStore as _, PutOutcome, SqliteMailboxStore, StoreLimits},
};
use pigeon_proto::{mailbox::MailboxId, mailbox_v1::RegistrationRecord};
use rusqlite::Connection;

const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 100,
    mailbox_slots: None,
};
const DB_FILE: &str = "mailboxes.db";

fn admission(max_mailboxes: u64) -> AdmissionPolicy {
    AdmissionPolicy::Open {
        max_mailboxes: NonZeroU64::new(max_mailboxes).unwrap(),
    }
}

fn write_public_key() -> MailboxWritePublicKey {
    MailboxWriteKey::generate_for_tests()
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
    let mailbox_key = MailboxKey::generate_for_tests().unwrap();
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

/// Limits whose share of a mailbox is `total` over `slots` (or the held count).
fn shared_limits(total: u64, slots: Option<u64>) -> StoreLimits {
    StoreLimits {
        max_total_bytes: total,
        max_blobs_per_mailbox: 100,
        mailbox_slots: slots.and_then(NonZeroU64::new),
    }
}

#[test]
fn a_store_opens_at_one_mib_per_mailbox_and_is_refused_one_byte_below() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let floor = MIN_MAILBOX_BYTES;
    let store = SqliteMailboxStore::open(&path, shared_limits(2 * floor, Some(2))).unwrap();
    assert_eq!(store.mailbox_byte_cap(), floor);
    drop(store);
    let error = SqliteMailboxStore::open(&path, shared_limits(2 * floor - 1, Some(2))).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("--max-mailboxes"), "{text}");
    assert!(text.contains(&format!("at least {}", 2 * floor)), "{text}");
}

#[test]
fn a_node_with_closed_admission_and_no_mailbox_gives_one_mailbox_the_whole_total() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let store =
        SqliteMailboxStore::open(&path, shared_limits(3 * MIN_MAILBOX_BYTES, None)).unwrap();
    assert_eq!(store.mailbox_byte_cap(), 3 * MIN_MAILBOX_BYTES);
    drop(store);
    // The floor is about one mailbox too: a total below it is refused.
    assert!(SqliteMailboxStore::open(&path, shared_limits(MIN_MAILBOX_BYTES - 1, None)).is_err());
}

#[test]
fn lowering_max_mailboxes_below_the_held_count_divides_the_total_by_the_held_count() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let floor = MIN_MAILBOX_BYTES;
    {
        let store = SqliteMailboxStore::open(&path, shared_limits(8 * floor, Some(4))).unwrap();
        for _ in 0..3 {
            let record = MailboxRegistration::sign(
                &MailboxKey::generate_for_tests().unwrap(),
                1,
                &write_public_key(),
            )
            .unwrap();
            assert_eq!(
                store.register(&record, admission(4)).unwrap(),
                RegisterOutcome::Registered
            );
        }
    }
    // Two slots now, three mailboxes held: the three share the total, so the
    // caps sum to the total and not past it.
    let store = SqliteMailboxStore::open(&path, shared_limits(3 * floor, Some(2))).unwrap();
    assert_eq!(store.mailbox_byte_cap(), floor);
    drop(store);
    // One byte less: refused, and only the total is named as the fix.
    let error = SqliteMailboxStore::open(&path, shared_limits(3 * floor - 1, Some(2))).unwrap_err();
    let text = error.to_string();
    assert!(text.contains(&format!("at least {}", 3 * floor)), "{text}");
    assert!(!text.contains("--max-mailboxes"), "{text}");
}

/// A database that holds `bytes` in one mailbox, written by a node with
/// `limits` (a larger share than the one a later start will give).
fn database_with_one_mailbox_holding(path: &Path, limits: StoreLimits, bytes: u64) {
    let store = SqliteMailboxStore::open(path, limits).unwrap();
    let blob = vec![7; usize::try_from(bytes).unwrap()];
    let mailbox_id = MailboxId::new([9; 32]);
    assert_eq!(seed_blob(&store, &mailbox_id, &blob), PutOutcome::Stored);
}

/// The text of the refusal of a start with `limits`, or a failure if it starts.
fn refusal_text(path: &Path, limits: StoreLimits) -> String {
    match SqliteMailboxStore::open(path, limits) {
        Ok(_) => panic!("the store must not open with {limits:?}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn raising_max_mailboxes_over_a_full_mailbox_is_refused_and_the_named_fixes_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let floor = MIN_MAILBOX_BYTES;
    // Two slots over 4 MiB gave the mailbox 2 MiB, and it filled them.
    database_with_one_mailbox_holding(&path, shared_limits(4 * floor, Some(2)), 2 * floor);
    // Four slots give 1 MiB: the mailbox holds 1 MiB over its share, and the
    // total has nothing left after four shares to hold it.
    let text = refusal_text(&path, shared_limits(4 * floor, Some(4)));
    assert!(text.contains(&format!("at least {}", 8 * floor)), "{text}");
    assert!(
        text.contains("lower --max-mailboxes to at most 2"),
        "{text}"
    );
    // Each fix named starts, and the old setting does.
    for limits in [
        shared_limits(8 * floor, Some(4)),
        shared_limits(9 * floor, Some(4)),
        shared_limits(4 * floor, Some(2)),
    ] {
        SqliteMailboxStore::open(&path, limits).unwrap();
    }
}

#[test]
fn opening_admission_over_a_mailbox_that_filled_the_whole_total_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let floor = MIN_MAILBOX_BYTES;
    // Closed admission and no mailbox held: the one mailbox may hold the total.
    database_with_one_mailbox_holding(&path, shared_limits(4 * floor, None), 3 * floor);
    // Admission opened with two slots: the share is 2 MiB, 1 MiB is over it.
    let text = refusal_text(&path, shared_limits(4 * floor, Some(2)));
    assert!(text.contains(&format!("at least {}", 6 * floor)), "{text}");
    assert!(
        text.contains("lower --max-mailboxes to at most 1"),
        "{text}"
    );
    for limits in [
        shared_limits(6 * floor, Some(2)),
        shared_limits(4 * floor, Some(1)),
        shared_limits(4 * floor, None),
    ] {
        SqliteMailboxStore::open(&path, limits).unwrap();
    }
}

#[test]
fn a_mailbox_over_its_share_starts_when_the_remainder_of_the_total_holds_the_excess() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let floor = MIN_MAILBOX_BYTES;
    database_with_one_mailbox_holding(&path, shared_limits(4 * floor, Some(2)), floor + 3);
    // Four slots over 4 MiB + 3: the share is 1 MiB and 3 bytes are left over,
    // exactly the bytes the mailbox holds above its share.
    let store = SqliteMailboxStore::open(&path, shared_limits(4 * floor + 3, Some(4))).unwrap();
    assert_eq!(store.mailbox_byte_cap(), floor);
    drop(store);
    // One byte less of room and the start is refused.
    refusal_text(&path, shared_limits(4 * floor + 2, Some(4)));
}

#[test]
fn a_tombstone_in_the_file_refuses_the_removed_record_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let mailbox_key = MailboxKey::generate_for_tests().unwrap();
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
