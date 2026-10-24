// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` registry: the shared contract on a database file, and what only
//! a file can show (restart, a second handle, races, corrupt rows).

use std::sync::{Arc, Barrier};

use pigeon_crypto::error::MailboxRegistrationError;

use super::{super::tests::sqlite, *};
use crate::{
    registry::{
        RegisterRefusal,
        tests::{Owner, closed, contract, open},
    },
    store::tests::LIMITS,
};

/// A registry on its own database file, which lives as long as the value.
struct OnDisk {
    _dir: tempfile::TempDir,
    store: SqliteMailboxStore,
}

/// A fresh registry on its own database file.
fn on_disk() -> Box<dyn MailboxRegistry> {
    let (dir, store) = sqlite();
    Box::new(OnDisk { _dir: dir, store })
}

impl MailboxRegistry for OnDisk {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: AdmissionPolicy,
    ) -> Result<RegisterOutcome, StoreError> {
        self.store.register(record, admission)
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        self.store.registration(mailbox_id)
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        self.store.remove(mailbox_id)
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        self.store.floor(mailbox_id)
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        self.store.mailbox_count()
    }
}

#[test]
fn the_sqlite_registry_meets_the_contract() {
    contract(on_disk);
}

#[test]
fn a_registration_and_a_tombstone_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let (kept, removed) = (Owner::new(), Owner::new());
    let (kept_record, removed_record) = (kept.record(2), removed.record(5));
    {
        let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
        store.register(&kept_record, open(10)).unwrap();
        store.register(&removed_record, open(10)).unwrap();
        assert!(store.remove(&removed.id()).unwrap());
    }
    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    assert_eq!(store.registration(&kept.id()).unwrap(), Some(kept_record));
    assert_eq!(store.mailbox_count().unwrap(), 1);
    assert_eq!(
        store.floor(&removed.id()).unwrap(),
        StoredFloor::Tombstone { highest_version: 5 }
    );
    // The tombstone still holds after the restart: the removed record's own
    // bytes are refused, a higher version registers.
    assert_eq!(
        store.register(&removed_record, open(10)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::Record(
            MailboxRegistrationError::VersionNotAboveFloor
        ))
    );
    assert_eq!(
        store.register(&removed.record(6), open(10)).unwrap(),
        RegisterOutcome::Registered
    );
}

#[test]
fn a_version_above_the_signed_64_bit_range_is_stored_and_read_back() {
    // SQLite integers are signed; the version is stored as 8 bytes so the top
    // half of the u64 range is not lost.
    let (_dir, store) = sqlite();
    let owner = Owner::new();
    let record = owner.record(u64::MAX - 1);
    store.register(&record, open(10)).unwrap();
    assert_eq!(store.registration(&owner.id()).unwrap(), Some(record));
    assert!(store.remove(&owner.id()).unwrap());
    assert_eq!(
        store.floor(&owner.id()).unwrap(),
        StoredFloor::Tombstone {
            highest_version: u64::MAX - 1
        }
    );
    assert_eq!(
        store.register(&owner.record(u64::MAX), open(10)).unwrap(),
        RegisterOutcome::Registered
    );
}

#[test]
fn a_second_handle_sees_the_registration_and_the_floor_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let (first, second) = (
        SqliteMailboxStore::open(&path, LIMITS).unwrap(),
        SqliteMailboxStore::open(&path, LIMITS).unwrap(),
    );
    let owner = Owner::new();
    let record = owner.record(1);
    first.register(&record, open(10)).unwrap();
    assert_eq!(second.registration(&owner.id()).unwrap(), Some(record));
    // The other handle's floor applies to this handle's write.
    assert_eq!(
        second.register(&owner.record(1), open(10)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::Record(
            MailboxRegistrationError::SameVersionOtherBytes
        ))
    );
}

#[test]
fn the_quota_counts_mailboxes_registered_by_another_handle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let first = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    let second = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    assert_eq!(
        first.register(&Owner::new().record(1), open(1)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(
        second.register(&Owner::new().record(1), open(1)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
}

/// Threads on two separate connections to one database file, all racing for a
/// quota smaller than the number of attempts: exactly the quota succeeds (the
/// count and the insert are one transaction).
#[test]
fn concurrent_registrations_on_two_handles_never_exceed_the_quota() {
    const THREADS: usize = 8;
    const ATTEMPTS_PER_THREAD: usize = 4;
    const QUOTA: u64 = 10;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let handles = [
        Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap()),
        Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap()),
    ];
    let start = Arc::new(Barrier::new(THREADS));
    let workers: Vec<_> = (0..THREADS)
        .map(|thread| {
            let handle = Arc::clone(&handles[thread % handles.len()]);
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                let records: Vec<_> = (0..ATTEMPTS_PER_THREAD)
                    .map(|_| Owner::new().record(1))
                    .collect();
                start.wait();
                records
                    .iter()
                    .map(|record| handle.register(record, open(QUOTA)).unwrap())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let outcomes: Vec<RegisterOutcome> = workers
        .into_iter()
        .flat_map(|worker| worker.join().unwrap())
        .collect();

    let count = |wanted: RegisterOutcome| outcomes.iter().filter(|o| **o == wanted).count() as u64;
    assert_eq!(outcomes.len(), THREADS * ATTEMPTS_PER_THREAD);
    assert_eq!(count(RegisterOutcome::Registered), QUOTA);
    assert_eq!(
        count(RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)),
        (THREADS * ATTEMPTS_PER_THREAD) as u64 - QUOTA
    );
    for handle in &handles {
        assert_eq!(handle.mailbox_count().unwrap(), QUOTA);
    }
}

/// Eight different records of one version race for one mailbox: exactly one is
/// stored and the others are refused, so two write keys never share a version.
#[test]
fn concurrent_records_of_one_version_store_exactly_one() {
    const THREADS: usize = 8;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let handles = [
        Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap()),
        Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap()),
    ];
    let owner = Owner::new();
    let records: Vec<_> = (0..THREADS).map(|_| owner.record(1)).collect();
    let start = Arc::new(Barrier::new(THREADS));
    let workers: Vec<_> = records
        .iter()
        .enumerate()
        .map(|(thread, record)| {
            let handle = Arc::clone(&handles[thread % handles.len()]);
            let start = Arc::clone(&start);
            let record = *record;
            std::thread::spawn(move || {
                start.wait();
                handle.register(&record, open(10)).unwrap()
            })
        })
        .collect();
    let outcomes: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();

    let winners: Vec<_> = outcomes
        .iter()
        .enumerate()
        .filter(|(_, outcome)| **outcome == RegisterOutcome::Registered)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(winners.len(), 1, "{outcomes:?}");
    for (index, outcome) in outcomes.iter().enumerate() {
        if index != winners[0] {
            assert_eq!(
                *outcome,
                RegisterOutcome::Refused(RegisterRefusal::Record(
                    MailboxRegistrationError::SameVersionOtherBytes
                ))
            );
        }
    }
    assert_eq!(
        handles[0].registration(&owner.id()).unwrap(),
        Some(records[winners[0]])
    );
}

#[test]
fn a_refused_record_leaves_the_tables_as_they_were() {
    let (_dir, store) = sqlite();
    let owner = Owner::new();
    let record = owner.record(3);
    store.register(&record, open(10)).unwrap();
    assert!(store.remove(&owner.id()).unwrap());
    let before = (
        store.mailbox_count().unwrap(),
        store.floor(&owner.id()).unwrap(),
    );
    let _ = store.register(&owner.record(3), open(10)).unwrap();
    let _ = store.register(&owner.record(4), closed()).unwrap();
    assert_eq!(
        (
            store.mailbox_count().unwrap(),
            store.floor(&owner.id()).unwrap()
        ),
        before
    );
}

fn plant(store: &SqliteMailboxStore, sql: &str, params: impl rusqlite::Params) {
    lock(&store.inner).conn.execute(sql, params).unwrap();
}

/// The columns of a good row for `record`, in table order after the id.
fn good_columns(record: &MailboxRegistration) -> [Vec<u8>; 4] {
    [
        record.mailbox_public_key().serialize().to_vec(),
        record.version().to_be_bytes().to_vec(),
        record.write_public_key().serialize().to_vec(),
        record.signature().as_bytes().to_vec(),
    ]
}

fn plant_registration(store: &SqliteMailboxStore, id: &MailboxId, columns: &[Vec<u8>; 4]) {
    plant(
        store,
        "INSERT OR REPLACE INTO mailbox_registrations VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            id.as_bytes().as_slice(),
            columns[0],
            columns[1],
            columns[2],
            columns[3]
        ],
    );
}

#[test]
fn a_stored_registration_that_is_not_canonical_is_an_error_not_an_absence() {
    let (_dir, store) = sqlite();
    let owner = Owner::new();
    let id = owner.id();
    let good = good_columns(&owner.record(1));
    // Each case breaks one column: the mailbox key (wrong type byte), the
    // version (7 bytes), the write key (too short), the signature (empty).
    let broken = [
        (0, vec![6_u8; 33]),
        (1, vec![0_u8; 7]),
        (2, vec![5_u8; 32]),
        (3, vec![]),
    ];
    for (column, bytes) in broken {
        let mut columns = good.clone();
        columns[column] = bytes;
        plant_registration(&store, &id, &columns);
        let err = store.registration(&id).unwrap_err();
        assert!(err.to_string().contains("corrupt database"), "{err}");
        assert!(store.floor(&id).is_err(), "column {column}");
        // A corrupt row must not read as "no registration" and let a record in.
        assert!(
            store.register(&owner.record(2), open(10)).is_err(),
            "column {column}"
        );
    }
}

#[test]
fn a_registration_filed_under_another_mailbox_id_is_an_error() {
    let (_dir, store) = sqlite();
    let (owner, other) = (Owner::new(), Owner::new());
    let record = owner.record(1);
    plant(
        &store,
        "INSERT INTO mailbox_registrations VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            other.id().as_bytes().as_slice(),
            record.mailbox_public_key().serialize().as_slice(),
            record.version().to_be_bytes().as_slice(),
            record.write_public_key().serialize().as_slice(),
            record.signature().as_bytes().as_slice()
        ],
    );
    let err = store.registration(&other.id()).unwrap_err();
    assert!(err.to_string().contains("another mailbox id"), "{err}");
}

#[test]
fn a_tombstone_with_a_version_of_the_wrong_length_is_an_error() {
    let (_dir, store) = sqlite();
    let owner = Owner::new();
    plant(
        &store,
        "INSERT INTO mailbox_tombstones VALUES (?1, ?2)",
        params![owner.id().as_bytes().as_slice(), vec![1_u8; 4]],
    );
    assert!(store.floor(&owner.id()).is_err());
    assert!(store.register(&owner.record(1), open(10)).is_err());
}
