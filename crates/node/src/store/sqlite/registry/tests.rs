// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLite` registry: the shared contract on a database file, and what only
//! a file can show (restart, a second handle, races, corrupt rows).

use std::{
    cell::Cell,
    rc::Rc,
    sync::{Arc, Barrier, mpsc},
    time::Duration,
};

use pigeon_crypto::{error::MailboxRegistrationError, work_count};

use super::{super::tests::sqlite, *};
use crate::{
    registry::{
        RegisterRefusal,
        tests::{
            Owner, a_commit_bound_charges_accepted_commits_only,
            a_replay_of_older_versions_cannot_hold_back_the_newest, closed, contract, open,
        },
    },
    store::tests::LIMITS,
};

/// The longest a test waits for an answer that must come at once. The wait
/// ends when the answer arrives, so this only stops a hang.
const HANG_GUARD: Duration = Duration::from_secs(30);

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
    let canonical = Corruption::RegistrationNotCanonical;
    let broken = [
        (0, vec![6_u8; 33], canonical),
        (1, vec![0_u8; 7], Corruption::VersionLength),
        (2, vec![5_u8; 32], canonical),
        (3, vec![], canonical),
    ];
    for (column, bytes, fact) in broken {
        let mut columns = good.clone();
        columns[column] = bytes;
        plant_registration(&store, &id, &columns);
        let err = store.registration(&id).unwrap_err();
        assert!(
            matches!(err, StoreError::Corrupt(found) if found == fact),
            "column {column}: {err}"
        );
        assert!(
            matches!(store.floor(&id), Err(StoreError::Corrupt(found)) if found == fact),
            "column {column}"
        );
        // A corrupt row must not read as "no registration" and let a record in.
        assert!(
            matches!(
                store.register(&owner.record(2), open(10)),
                Err(StoreError::Corrupt(found)) if found == fact
            ),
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
    assert!(
        matches!(err, StoreError::Corrupt(Corruption::RegistrationMisfiled)),
        "{err}"
    );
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
    assert!(matches!(
        store.floor(&owner.id()),
        Err(StoreError::Corrupt(Corruption::VersionLength))
    ));
    assert!(matches!(
        store.register(&owner.record(1), open(10)),
        Err(StoreError::Corrupt(Corruption::VersionLength))
    ));
}

/// A record for the same id as `record` whose signature covers other fields.
fn forged_like(record: &MailboxRegistration) -> MailboxRegistration {
    MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        record.version() + 1,
        &record.write_public_key().serialize(),
        record.signature().as_bytes(),
    )
    .unwrap()
}

/// The signature is checked before the store mutex, so a bad signature is
/// refused while another thread holds the mutex (ADR 0021 section 2.3). The
/// test thread takes the mutex *before* the worker exists, so the worker can
/// never win it: a registration that waits for the mutex before it checks the
/// signature hangs until `HANG_GUARD`, on every run.
#[test]
fn a_bad_signature_is_refused_while_the_store_mutex_is_held() {
    let (_dir, store) = sqlite();
    let store = Arc::new(store);
    let forged = forged_like(&Owner::new().record(1));
    let held = lock(&store.inner);
    let (sender, receiver) = mpsc::channel();
    let worker = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            sender.send(store.register(&forged, open(10))).unwrap();
        })
    };
    let outcome = receiver
        .recv_timeout(HANG_GUARD)
        .expect("a bad signature waited for the store mutex")
        .unwrap();
    drop(held);
    worker.join().unwrap();
    assert_eq!(
        outcome,
        RegisterOutcome::Refused(RegisterRefusal::Record(
            MailboxRegistrationError::InvalidSignature
        ))
    );
}

/// Two handles on one file, and the second one writes in the gap between the
/// first handle's plain reads and its `BEGIN IMMEDIATE` (the seam of
/// `race_seam`): the order is fixed by the test, so no scheduler is involved.
fn two_handles() -> (
    tempfile::TempDir,
    Arc<SqliteMailboxStore>,
    Arc<SqliteMailboxStore>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let first = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    let second = Arc::new(SqliteMailboxStore::open(&path, LIMITS).unwrap());
    (dir, first, second)
}

/// The decision of the plain reads is only a reason to open the transaction:
/// a version that a second handle stored since is the floor inside it, so the
/// older record is refused and the newer one stays.
#[test]
fn a_record_that_a_second_handle_has_since_superseded_is_refused_inside_the_write_transaction() {
    let (_dir, first, second) = two_handles();
    let owner = Owner::new();
    let (older, newer) = (owner.record(1), owner.record(2));
    {
        let second = Arc::clone(&second);
        race_seam::run_once_after_plain_reads(move || {
            assert_eq!(
                second.register(&newer, open(10)).unwrap(),
                RegisterOutcome::Registered
            );
        });
    }
    assert_eq!(
        first.register(&older, open(10)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::Record(
            MailboxRegistrationError::VersionNotAboveFloor
        ))
    );
    assert_eq!(
        first
            .registration(&owner.id())
            .unwrap()
            .map(|held| held.version()),
        Some(2),
        "the older record must not replace the newer one"
    );
}

/// The quota is counted again inside the transaction: a second handle that took
/// the last place since the plain reads leaves this record over the quota.
#[test]
fn a_second_handle_that_takes_the_last_place_before_the_write_is_not_overshot() {
    let (_dir, first, second) = two_handles();
    let (late, early) = (Owner::new(), Owner::new());
    {
        let second = Arc::clone(&second);
        let early = early.record(1);
        race_seam::run_once_after_plain_reads(move || {
            assert_eq!(
                second.register(&early, open(1)).unwrap(),
                RegisterOutcome::Registered
            );
        });
    }
    assert_eq!(
        first.register(&late.record(1), open(1)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
    assert_eq!(first.mailbox_count().unwrap(), 1);
    assert_eq!(first.registration(&late.id()).unwrap(), None);
}

/// A second connection that holds `BEGIN IMMEDIATE` would block (and, after the
/// busy timeout, fail) any registration that opens a write transaction. Every
/// refusal below is decided on plain reads, so each returns its own outcome and
/// never a store error: a rejected registration opens no write transaction.
#[test]
fn a_refused_registration_opens_no_write_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    let (held, removed, fresh) = (Owner::new(), Owner::new(), Owner::new());
    let held_record = held.record(3);
    store.register(&held_record, open(2)).unwrap();
    store.register(&removed.record(5), open(2)).unwrap();
    assert!(store.remove(&removed.id()).unwrap());
    // One registration is held; the quota of 1 below is full, the node of
    // `closed()` takes no new mailbox.
    let writer = rusqlite::Connection::open(&path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();

    let refusal = |error| RegisterOutcome::Refused(RegisterRefusal::Record(error));
    assert_eq!(
        store.register(&forged_like(&held_record), open(2)).unwrap(),
        refusal(MailboxRegistrationError::InvalidSignature)
    );
    assert_eq!(
        store.register(&held.record(2), open(2)).unwrap(),
        refusal(MailboxRegistrationError::VersionNotAboveFloor)
    );
    assert_eq!(
        store.register(&held.record(3), open(2)).unwrap(),
        refusal(MailboxRegistrationError::SameVersionOtherBytes)
    );
    assert_eq!(
        store.register(&removed.record(5), open(2)).unwrap(),
        refusal(MailboxRegistrationError::VersionNotAboveFloor)
    );
    assert_eq!(
        store.register(&fresh.record(1), closed()).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::Closed)
    );
    assert_eq!(
        store.register(&fresh.record(1), open(1)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
    // The same record again is a repeat: also no write.
    assert_eq!(
        store.register(&held_record, open(2)).unwrap(),
        RegisterOutcome::AlreadyRegistered
    );
    writer.execute_batch("ROLLBACK").unwrap();
}

/// The work of one `register` on this thread, with its outcome. Earlier work
/// (the fixtures sign and verify too) is dropped first.
fn counted_register(
    store: &SqliteMailboxStore,
    record: &MailboxRegistration,
    admission: AdmissionPolicy,
) -> (RegisterOutcome, work_count::WorkCounts) {
    work_count::reset();
    let outcome = store.register(record, admission).unwrap();
    (outcome, work_count::take())
}

/// Every outcome of a `Register` on the `SQLite` store checks the signature
/// exactly once (ADR 0021 sections 2.3 and 2.5): once outside the lock, and not
/// again inside the write transaction that an insert or a replace opens. The
/// other counted work is not compared: the store reads and decodes rows that
/// the in-memory registry does not have, which the equal-work test of
/// `constant_work.rs` leaves out for the same reason.
#[test]
fn every_outcome_on_sqlite_checks_the_signature_exactly_once() {
    let (_dir, store) = sqlite();
    let (held, removed, fresh) = (Owner::new(), Owner::new(), Owner::new());
    let (inserted, work) = counted_register(&store, &held.record(3), open(3));
    assert_eq!(inserted, RegisterOutcome::Registered);
    assert_eq!(work.classical_signature_checks, 1, "insert: {work:?}");
    store.register(&removed.record(5), open(3)).unwrap();
    assert!(store.remove(&removed.id()).unwrap());

    let refusal = |error| RegisterOutcome::Refused(RegisterRefusal::Record(error));
    // One signed record for the replace and its repeat: signing twice would give
    // other bytes at the same version.
    let replaced = held.record(4);
    let cases = [
        ("replace", replaced, open(3), RegisterOutcome::Updated),
        (
            "repeat",
            replaced,
            open(3),
            RegisterOutcome::AlreadyRegistered,
        ),
        (
            "bad signature",
            forged_like(&replaced),
            open(3),
            refusal(MailboxRegistrationError::InvalidSignature),
        ),
        (
            "version below the floor",
            held.record(2),
            open(3),
            refusal(MailboxRegistrationError::VersionNotAboveFloor),
        ),
        (
            "tombstone floor",
            removed.record(5),
            open(3),
            refusal(MailboxRegistrationError::VersionNotAboveFloor),
        ),
        (
            "closed node",
            fresh.record(1),
            closed(),
            RegisterOutcome::Refused(RegisterRefusal::Closed),
        ),
        (
            "quota full",
            fresh.record(1),
            open(1),
            RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded),
        ),
    ];
    for (name, record, admission, expected) in cases {
        let (outcome, work) = counted_register(&store, &record, admission);
        assert_eq!(outcome, expected, "{name}");
        assert_eq!(work.classical_signature_checks, 1, "{name}: {work:?}");
        assert_eq!(work.post_quantum_signature_checks, 0, "{name}: {work:?}");
    }
}

/// The commit bound on the `SQLite` store: the shared
/// contract, and the lock leg. A second connection holds `BEGIN IMMEDIATE`, so a
/// `CommitRate` that opened its write transaction (or checked the bucket only
/// inside it) would wait the busy timeout of 5 s and fail with a store error
/// instead of answering.
#[test]
fn the_sqlite_registry_bounds_the_commits_of_one_mailbox_with_no_write_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    let writer = rusqlite::Connection::open(&path).unwrap();
    a_commit_bound_charges_accepted_commits_only(&store, &|body| {
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        body();
        writer.execute_batch("ROLLBACK").unwrap();
    });
}

/// The mark of the bucket on the `SQLite` store (case C22): the same contract
/// as the memory adapter, on a database file.
#[test]
fn the_sqlite_registry_does_not_let_a_replay_hold_back_the_newest_version() {
    let (_dir, store) = sqlite();
    a_replay_of_older_versions_cannot_hold_back_the_newest(&store);
}

/// The decision that charges is the one inside the write transaction: a second
/// handle superseded the record after the plain reads, so this handle refuses it
/// there and has charged nothing; its last token is still there afterwards.
/// A charge on the plain-read decision would have taken it.
#[test]
fn a_refusal_found_inside_the_write_transaction_charges_no_commit() {
    let (_dir, first, second) = two_handles();
    let owner = Owner::new();
    // An insert and fourteen replaces: fifteen of the sixteen commits.
    assert_eq!(
        first.register(&owner.record(1), open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    for version in 2..=15 {
        assert_eq!(
            first.register(&owner.record(version), open(10)).unwrap(),
            RegisterOutcome::Updated
        );
    }
    let (stale, newer) = (owner.record(16), owner.record(20));
    let hook_ran = Rc::new(Cell::new(false));
    {
        let (second, hook_ran) = (Arc::clone(&second), Rc::clone(&hook_ran));
        race_seam::run_once_after_plain_reads(move || {
            hook_ran.set(true);
            assert_eq!(
                second.register(&newer, open(10)).unwrap(),
                RegisterOutcome::Updated
            );
        });
    }
    assert_eq!(
        first.register(&stale, open(10)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::Record(
            MailboxRegistrationError::VersionNotAboveFloor
        ))
    );
    assert!(hook_ran.get(), "the second handle did not write in the gap");

    assert_eq!(
        first.register(&owner.record(21), open(10)).unwrap(),
        RegisterOutcome::Updated,
        "the last token of the bucket was not taken by the refused record"
    );
    assert_eq!(
        first.register(&owner.record(22), open(10)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::CommitRate),
        "and that was the sixteenth commit"
    );
}

/// A second connection that holds a read transaction keeps `SQLite` from
/// committing: the commit waits the busy timeout (5 s) and fails. The store
/// error charges no commit and counts no mailbox; the bucket and the count are
/// what a store that never tried would have.
#[test]
fn a_commit_that_fails_charges_nothing_and_counts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes.db");
    let store = SqliteMailboxStore::open(&path, LIMITS).unwrap();
    let reader = rusqlite::Connection::open(&path).unwrap();
    let rows = || -> i64 {
        reader
            .query_row("SELECT COUNT(*) FROM mailbox_registrations", [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    let hold_a_read = || {
        reader.execute_batch("BEGIN").unwrap();
        let _ = rows();
    };

    // An insert that cannot commit.
    let owner = Owner::new();
    let insert = owner.record(1);
    hold_a_read();
    assert!(matches!(
        store.register(&insert, open(10)),
        Err(StoreError::Database(_))
    ));
    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(store.mailbox_count().unwrap(), 0);
    assert_eq!(rows(), 0);
    // Its charge would be the sixteenth of the sixteen commits below.
    assert_eq!(
        store.register(&insert, open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    for version in 2..=16 {
        assert_eq!(
            store.register(&owner.record(version), open(10)).unwrap(),
            RegisterOutcome::Updated,
            "commit {version} of 16"
        );
    }
    assert_eq!(store.mailbox_count().unwrap(), 1);

    // A replace that cannot commit, with two commits left in the bucket.
    let other = Owner::new();
    assert_eq!(
        store.register(&other.record(1), open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    for version in 2..=14 {
        store.register(&other.record(version), open(10)).unwrap();
    }
    hold_a_read();
    assert!(matches!(
        store.register(&other.record(15), open(10)),
        Err(StoreError::Database(_))
    ));
    reader.execute_batch("COMMIT").unwrap();
    for version in 15..=16 {
        assert_eq!(
            store.register(&other.record(version), open(10)).unwrap(),
            RegisterOutcome::Updated,
            "commit {version} of 16"
        );
    }
    assert_eq!(
        store.register(&other.record(17), open(10)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::CommitRate)
    );
    assert_eq!(store.mailbox_count().unwrap(), 2);
    assert_eq!(rows(), 2);
}

/// After the open, a refusal for the quota runs no `SELECT COUNT(*)`: the count
/// is kept. Counted by the test seam of `count_seam`, never
/// by time. The store is filled to its quota on this handle, then a hundred
/// valid records for ids it does not hold are refused, and `mailbox_count` is
/// read too.
#[test]
fn a_quota_refusal_runs_no_count_query_after_the_open() {
    const QUOTA: u64 = 3;
    let (_dir, store) = sqlite();
    let counted_at_open = count_seam::counts();
    assert!(counted_at_open > 0, "the open counts once");
    for _ in 0..QUOTA {
        assert_eq!(
            store
                .register(&Owner::new().record(1), open(QUOTA))
                .unwrap(),
            RegisterOutcome::Registered
        );
    }
    for _ in 0..100 {
        assert_eq!(
            store
                .register(&Owner::new().record(1), open(QUOTA))
                .unwrap(),
            RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
        );
    }
    assert_eq!(store.mailbox_count().unwrap(), QUOTA);
    assert_eq!(count_seam::counts(), counted_at_open);
}

/// A second handle that inserts and removes moves the quota of this handle:
/// the kept count is read again when `data_version` says
/// another connection committed, so the quota holds across handles in both
/// directions.
#[test]
fn a_second_handles_inserts_and_removals_move_the_quota_of_this_handle() {
    let (_dir, first, second) = two_handles();
    let (taken, kept, fresh) = (Owner::new(), Owner::new(), Owner::new());
    for owner in [&taken, &kept] {
        assert_eq!(
            second.register(&owner.record(1), open(2)).unwrap(),
            RegisterOutcome::Registered
        );
    }
    assert_eq!(
        first.register(&fresh.record(1), open(2)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
    assert_eq!(first.mailbox_count().unwrap(), 2);

    assert!(second.remove(&taken.id()).unwrap());
    assert_eq!(
        first.register(&fresh.record(1), open(2)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(first.mailbox_count().unwrap(), 2);
    assert_eq!(second.mailbox_count().unwrap(), 2);
}

/// `data_version` is read before the count: a second handle
/// that takes the last place between the two is counted, or leaves a version
/// that the next read finds changed. Read after the count, the insert would be in
/// neither, and this handle would register past `max_mailboxes`.
#[test]
fn an_insert_between_the_version_read_and_the_count_is_seen() {
    let (_dir, first, second) = two_handles();
    let (earlier, between, fresh) = (Owner::new(), Owner::new(), Owner::new());
    // The second handle commits first, so the first handle takes the recount
    // path on its next admission.
    assert_eq!(
        second.register(&earlier.record(1), open(2)).unwrap(),
        RegisterOutcome::Registered
    );
    let hook_ran = Rc::new(Cell::new(false));
    {
        let (second, hook_ran) = (Arc::clone(&second), Rc::clone(&hook_ran));
        let between = between.record(1);
        count_seam::run_once_after_version_read(move || {
            hook_ran.set(true);
            assert_eq!(
                second.register(&between, open(2)).unwrap(),
                RegisterOutcome::Registered
            );
        });
    }
    assert_eq!(
        first.register(&fresh.record(1), open(2)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
    assert!(hook_ran.get(), "the first handle did not recount");
    assert_eq!(first.mailbox_count().unwrap(), 2);
    assert_eq!(first.registration(&fresh.id()).unwrap(), None);
}
