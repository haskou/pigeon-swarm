// SPDX-License-Identifier: AGPL-3.0-only
//! Registration of ADR 0021 section 2.3, with real keys, real signatures and
//! real database files.
//!
//! The rules themselves are unit tests in `registry/tests.rs`,
//! `registration/tests.rs` and `store/sqlite/registry*`; here the pieces meet:
//! a record as wire bytes reaches the database file and survives a restart,
//! and a database of an older schema is refused and left as it is.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use pigeon_platform::{data_dir::private_tempdir, error_chain::chain_text};

use std::{num::NonZeroU64, path::Path, sync::Arc};

use common::mailbox_owner::{Owner, seed_blob};
use pigeon_crypto::{
    admission_token::AdmissionToken,
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
};
use pigeon_node::{
    connection_gate::{SourceKeys, SourcePrefix},
    registration::{RegisterDecision, RegistrationService},
    registry::{AdmissionPolicy, MailboxRegistry as _, RegisterOutcome, StoredFloor},
    store::{AdmissionTokenFile, MIN_MAILBOX_BYTES, PutOutcome, SqliteMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{Register, RegistrationRecord},
};
use rusqlite::Connection;

const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 100,
    mailbox_slots: None,
};
const DB_FILE: &str = "mailboxes.db";

fn admission(max_mailboxes: u64) -> AdmissionPolicy {
    AdmissionPolicy::open(NonZeroU64::new(max_mailboxes).unwrap())
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at_unix_secs(1_800_000_000))
}

fn write_public_key() -> MailboxWritePublicKey {
    MailboxWriteKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The record as a client sends it: wire bytes, decoded by the node's wire layer.
fn sent(record: &MailboxRegistration) -> Register {
    let on_the_wire = RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    };
    Register::without_token(RegistrationRecord::decode(&on_the_wire.encode()).unwrap())
}

#[test]
fn a_record_sent_as_wire_bytes_reaches_the_database_file_and_survives_a_restart() {
    let dir = private_tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let mailbox_key = MailboxKey::generate_for_tests().unwrap();
    let mailbox_id = mailbox_key.public_key().unwrap().mailbox_id();
    let first = MailboxRegistration::sign(&mailbox_key, 1, &write_public_key()).unwrap();
    {
        let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        let service = RegistrationService::new(store.clone(), admission(4), clock());
        assert_eq!(
            service.register(&sent(&first), None),
            RegisterDecision::Registered
        );
        assert_eq!(store.registration(&mailbox_id).unwrap(), Some(first));
    }

    // A restart finds it, and a second handle on the same file sees the same floor.
    let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    let other_handle = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    let service = RegistrationService::new(store.clone(), admission(4), clock());
    assert_eq!(store.registration(&mailbox_id).unwrap(), Some(first));
    assert_eq!(
        service.register(&sent(&first), None),
        RegisterDecision::AlreadyRegistered
    );

    // The owner rotates the write key with the next version; the old record,
    // its own bytes included, is below the floor from then on.
    let second = MailboxRegistration::sign(&mailbox_key, 2, &write_public_key()).unwrap();
    assert_eq!(
        service.register(&sent(&second), None),
        RegisterDecision::Registered
    );
    assert_eq!(
        other_handle.registration(&mailbox_id).unwrap(),
        Some(second)
    );
    assert_eq!(
        service.register(&sent(&first), None),
        RegisterDecision::Denied
    );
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
    let dir = private_tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let floor = MIN_MAILBOX_BYTES;
    let store = SqliteMailboxStore::open(&path, shared_limits(2 * floor, Some(2))).unwrap();
    assert_eq!(store.mailbox_byte_cap(), floor);
    drop(store);
    let error = SqliteMailboxStore::open(&path, shared_limits(2 * floor - 1, Some(2))).unwrap_err();
    let text = chain_text(&error);
    assert!(text.contains("--max-mailboxes"), "{text}");
    assert!(text.contains(&format!("at least {}", 2 * floor)), "{text}");
}

#[test]
fn a_node_with_closed_admission_and_no_mailbox_gives_one_mailbox_the_whole_total() {
    let dir = private_tempdir().unwrap();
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
    let dir = private_tempdir().unwrap();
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
                store
                    .register(&record, crate::common::admission_under(admission(4)))
                    .unwrap(),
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
    let text = chain_text(&error);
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
        Err(error) => chain_text(&error),
    }
}

#[test]
fn raising_max_mailboxes_over_a_full_mailbox_is_refused_and_the_named_fixes_start() {
    let dir = private_tempdir().unwrap();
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
    let dir = private_tempdir().unwrap();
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
    let dir = private_tempdir().unwrap();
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
    let dir = private_tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let mailbox_key = MailboxKey::generate_for_tests().unwrap();
    let mailbox_id = mailbox_key.public_key().unwrap().mailbox_id();
    let original = MailboxRegistration::sign(&mailbox_key, 4, &write_public_key()).unwrap();
    {
        let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        let service = RegistrationService::new(store.clone(), admission(4), clock());
        assert_eq!(
            service.register(&sent(&original), None),
            RegisterDecision::Registered
        );
        assert!(store.remove(&mailbox_id).unwrap());
    }

    let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    assert_eq!(
        store.floor(&mailbox_id).unwrap(),
        StoredFloor::Tombstone { highest_version: 4 }
    );
    let service = RegistrationService::new(store.clone(), admission(4), clock());
    // The original bytes at the tombstone's version are refused: the owner
    // rotates to version + 1.
    assert_eq!(
        service.register(&sent(&original), None),
        RegisterDecision::Denied
    );
    let next = MailboxRegistration::sign(&mailbox_key, 5, &write_public_key()).unwrap();
    assert_eq!(
        service.register(&sent(&next), None),
        RegisterDecision::Registered
    );
}

/// A database written by a node of an older schema is refused with the schema
/// number named and is left as it is: there is no step from an older layout.
#[test]
fn a_database_of_an_older_schema_is_refused_and_left_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let mailbox_key = MailboxKey::generate_for_tests().unwrap();
    let record = MailboxRegistration::sign(&mailbox_key, 1, &write_public_key()).unwrap();
    {
        let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        let service = RegistrationService::new(store, admission(4), clock());
        assert_eq!(
            service.register(&sent(&record), None),
            RegisterDecision::Registered
        );
    }
    for older in [0, 2, 3, 4] {
        Connection::open(&path)
            .unwrap()
            .execute_batch(&format!("PRAGMA user_version = {older};"))
            .unwrap();

        let text = refusal_text(&path, LIMITS);

        assert!(
            text.contains(&format!("unsupported mailbox database schema {older}")),
            "{text}"
        );
        let conn = Connection::open(&path).unwrap();
        let number: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        let registrations: i64 = conn
            .query_row("SELECT COUNT(*) FROM mailbox_registrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!((number, registrations), (older, 1), "schema {older}");
    }
}

/// The node's time in the tests below, and the lifetime of a test token.
const NOW_MS: u64 = 1_800_000_000_000;
const HOUR_MS: u64 = 3_600_000;

fn token_policy(max_mailboxes: u64) -> AdmissionPolicy {
    AdmissionPolicy::Token {
        max_mailboxes: NonZeroU64::new(max_mailboxes).unwrap(),
    }
}

/// What the owner's `issue` does to the file of `path`: a token of its own,
/// stored as its hash.
fn issue(path: &Path, max_mailboxes: u64) -> AdmissionToken {
    let token = crate::common::new_admission_token();
    AdmissionTokenFile::open(path)
        .unwrap()
        .issue(
            &token.hash(),
            NOW_MS + HOUR_MS,
            NOW_MS,
            NonZeroU64::new(max_mailboxes).unwrap(),
        )
        .unwrap();
    token
}

fn with_token(record: &MailboxRegistration, token: &AdmissionToken) -> Register {
    Register {
        record: RegistrationRecord::decode(&sent_record(record).encode()).unwrap(),
        admission_token: Some(token.to_wire()),
    }
}

fn sent_record(record: &MailboxRegistration) -> RegistrationRecord {
    RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    }
}

fn token_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at_unix_secs(NOW_MS / 1_000))
}

/// A token admits one new mailbox, spent in the registration transaction of the
/// database file: the second register with it is `Closed`, also after a
/// restart, and the spent token is not in the file any more.
#[test]
fn a_token_admits_one_new_mailbox_and_a_second_register_with_it_is_closed() {
    let dir = private_tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    drop(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    let token = issue(&path, 8);
    let (first, second) = (Owner::new(), Owner::new());
    {
        let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
        let service = RegistrationService::new(store.clone(), token_policy(8), token_clock());
        assert_eq!(
            service.register(&with_token(&first.record(1), &token), None),
            RegisterDecision::Registered
        );
        assert_eq!(
            service.register(&with_token(&second.record(1), &token), None),
            RegisterDecision::Closed
        );
        assert_eq!(store.registration(&second.id()).unwrap(), None);
    }
    let store = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    let service = RegistrationService::new(store.clone(), token_policy(8), token_clock());
    assert_eq!(
        service.register(&with_token(&second.record(1), &token), None),
        RegisterDecision::Closed
    );
    assert_eq!(store.mailbox_count().unwrap(), 1);
    assert_eq!(
        AdmissionTokenFile::open(&path)
            .unwrap()
            .list(NOW_MS)
            .unwrap(),
        []
    );
}

/// A token of one node (one data directory, one registry) admits nothing on
/// another.
#[test]
fn a_token_of_one_registry_admits_nothing_at_another_registry() {
    let (here, elsewhere) = (private_tempdir().unwrap(), private_tempdir().unwrap());
    let (here_path, elsewhere_path) = (here.path().join(DB_FILE), elsewhere.path().join(DB_FILE));
    for path in [&here_path, &elsewhere_path] {
        drop(SqliteMailboxStore::open(path, LIMITS).unwrap());
    }
    let token = issue(&here_path, 8);
    let other = Arc::new(SqliteMailboxStore::open(&elsewhere_path, LIMITS).unwrap());
    let service = RegistrationService::new(other.clone(), token_policy(8), token_clock());
    let owner = Owner::new();
    assert_eq!(
        service.register(&with_token(&owner.record(1), &token), None),
        RegisterDecision::Closed
    );
    assert_eq!(other.mailbox_count().unwrap(), 0);
}

/// Room for a few dozen mailboxes of the byte floor each.
const ROOMY: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 30,
    max_blobs_per_mailbox: 100,
    mailbox_slots: None,
};

fn open_service(path: &Path, max_mailboxes: u64) -> (Arc<SqliteMailboxStore>, RegistrationService) {
    let store = Arc::new(SqliteMailboxStore::open(path, ROOMY).unwrap());
    let service = RegistrationService::new(store.clone(), admission(max_mailboxes), token_clock());
    (store, service)
}

fn register_new(service: &RegistrationService, source: Option<SourceKeys>) -> RegisterDecision {
    let record = MailboxRegistration::sign(
        &MailboxKey::generate_for_tests().unwrap(),
        1,
        &write_public_key(),
    )
    .unwrap();
    service.register(&sent(&record), source)
}

/// The share of 640 mailboxes at the default divisor is 10 per source key.
#[test]
fn a_prefix_at_its_share_is_refused_quota_exceeded_and_another_prefix_still_registers() {
    let dir = private_tempdir().unwrap();
    let (store, service) = open_service(&dir.path().join(DB_FILE), 640);
    let first = Some(SourceKeys::single_level(SourcePrefix::V4(1)));
    for _ in 0..10 {
        assert_eq!(register_new(&service, first), RegisterDecision::Registered);
    }
    assert_eq!(
        register_new(&service, first),
        RegisterDecision::QuotaExceeded
    );
    assert_eq!(
        register_new(
            &service,
            Some(SourceKeys::single_level(SourcePrefix::V4(2)))
        ),
        RegisterDecision::Registered
    );
    assert_eq!(store.mailbox_count().unwrap(), 11);
}

/// The share is held in memory only: after a restart the key that filled its
/// share takes at most 8 more, and the figure does not grow with the restarts
/// beyond 8 each.
#[test]
fn after_a_restart_a_prefix_registers_at_most_eight_more_mailboxes() {
    let dir = private_tempdir().unwrap();
    let path = dir.path().join(DB_FILE);
    let source = Some(SourceKeys::single_level(SourcePrefix::V4(1)));
    {
        let (_store, service) = open_service(&path, 640);
        for _ in 0..10 {
            assert_eq!(register_new(&service, source), RegisterDecision::Registered);
        }
    }
    let (store, service) = open_service(&path, 640);
    for _ in 0..8 {
        assert_eq!(register_new(&service, source), RegisterDecision::Registered);
    }
    assert_eq!(
        register_new(&service, source),
        RegisterDecision::QuotaExceeded
    );
    assert_eq!(store.mailbox_count().unwrap(), 18);
}
