// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_core::seen_messages::{PER_SENDER_CAP, TOTAL_CAP};
use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_crypto::device::DeviceId;

use super::*;
use crate::database::Database;
use crate::seen_messages::{
    Insert, OwedAck, insert_in, lookup_bytes, names::Form, record, tests::times,
};

const A: AccountBytes = [0x0A; ACCOUNT_ID_LEN];
const B: AccountBytes = [0x0B; ACCOUNT_ID_LEN];
const C: AccountBytes = [0x0C; ACCOUNT_ID_LEN];
/// The clock of a test that does not look at it, in unix milliseconds.
const NOW_MS: u64 = 1_000_000;

fn database() -> (tempfile::TempDir, Database) {
    let (_, key, _) = crate::test_fixture::real_keys("seen evict unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = crate::test_fixture::new_database(&directory, &key);
    (directory, database)
}

fn id(number: u16) -> MessageId {
    let mut bytes = [0; MESSAGE_ID_LEN];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn owed(first_seen: u64) -> Vec<u8> {
    record::encode_owed(&OwedAck::new(
        first_seen,
        first_seen * 1_000,
        [7; 32],
        DeviceId::new(1).expect("device"),
        vec![1],
    ))
    .expect("owed")
}

/// Plants an entry without the counts, as a defect or an older writer would.
fn plant(
    transaction: &Transaction<'_>,
    form: Form,
    account: &AccountBytes,
    number: u16,
    seen: u64,
) {
    let value = match form {
        Form::Shown => record::encode_shown(times(seen)).to_vec(),
        Form::Owed => owed(seen),
    };
    RawRecords::put(
        transaction,
        &names::entry_name(form, account, &id(number)),
        &value,
    )
    .expect("plant");
}

fn has(database: &Database, form: Form, account: &AccountBytes, number: u16) -> bool {
    RawRecords::get(database, &names::entry_name(form, account, &id(number)))
        .expect("read")
        .is_some()
}

fn insert(database: &Database, account: &AccountBytes, number: u16) {
    let times = times(10_000 + u64::from(number));
    let value = record::encode_shown(times);
    assert_eq!(
        database
            .transaction(|transaction| insert_in(
                transaction,
                account,
                &id(number),
                Form::Shown,
                (&value, times.sender_time_ms),
                NOW_MS,
            ))
            .expect("insert"),
        Insert::Added
    );
}

fn rebuilt(database: &Database) {
    database
        .transaction(|transaction| counters::rebuild_in(transaction, NOW_MS))
        .expect("rebuild");
}

/// The rows of one account to plant: form, number, first-seen time.
type Planted<'a> = (AccountBytes, &'a [(Form, u16, u64)]);

fn plant_total_full(database: &Database, rows: &[Planted<'_>]) {
    database
        .transaction(|transaction| {
            for (account, entries) in rows {
                for (form, number, seen) in *entries {
                    plant(transaction, *form, account, *number, *seen);
                }
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
    rebuilt(database);
    // The set is declared full by its total: the rows stand for the rest.
    RawRecords::put(
        database,
        names::TOTAL_NAME,
        &record::encode_total(TOTAL_CAP).expect("total"),
    )
    .expect("total");
}

#[test]
fn a_sender_at_its_cap_gives_up_its_oldest_shown_entry_before_any_owed_one() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            plant(transaction, Form::Owed, &A, 0, 1);
            for number in 1..=u16::try_from(PER_SENDER_CAP - 1).expect("cap") {
                plant(
                    transaction,
                    Form::Shown,
                    &A,
                    number,
                    100 + u64::from(number),
                );
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
    rebuilt(&database);
    insert(&database, &A, 5_000);
    assert!(has(&database, Form::Owed, &A, 0), "the owed entry stays");
    assert!(
        !has(&database, Form::Shown, &A, 1),
        "the oldest shown entry goes"
    );
    assert!(has(&database, Form::Shown, &A, 2));
    assert!(has(&database, Form::Shown, &A, 5_000));
    let counts = database
        .transaction(|transaction| counters::read_in(transaction, &A, NOW_MS))
        .expect("counts");
    assert_eq!(counts.sender, PER_SENDER_CAP);
}

#[test]
fn a_sender_that_holds_only_owed_entries_gives_up_its_oldest_owed_one() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            for number in 0..u16::try_from(PER_SENDER_CAP).expect("cap") {
                plant(
                    transaction,
                    Form::Owed,
                    &A,
                    number,
                    100 + u64::from(u16::try_from(PER_SENDER_CAP).expect("cap") - number),
                );
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
    rebuilt(&database);
    insert(&database, &A, 5_000);
    let last = u16::try_from(PER_SENDER_CAP - 1).expect("cap");
    assert!(
        !has(&database, Form::Owed, &A, last),
        "the oldest first-seen goes"
    );
    assert!(has(&database, Form::Owed, &A, 0));
    assert!(has(&database, Form::Shown, &A, 5_000));
}

#[test]
fn the_first_seen_time_then_the_name_decides_between_two_shown_entries() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            plant(transaction, Form::Shown, &A, 9, 50);
            plant(transaction, Form::Shown, &A, 3, 50);
            plant(transaction, Form::Shown, &A, 1, 60);
            for number in 10..u16::try_from(PER_SENDER_CAP + 7).expect("cap") {
                plant(transaction, Form::Shown, &A, number, 500);
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
    rebuilt(&database);
    insert(&database, &A, 6_000);
    assert!(!has(&database, Form::Shown, &A, 3), "same time, lower name");
    assert!(has(&database, Form::Shown, &A, 9));
    assert!(has(&database, Form::Shown, &A, 1));
}

#[test]
fn another_sender_below_its_cap_loses_nothing_when_one_sender_is_full() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            plant(transaction, Form::Shown, &B, 1, 1);
            for number in 0..u16::try_from(PER_SENDER_CAP).expect("cap") {
                plant(transaction, Form::Shown, &A, number, 100);
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
    rebuilt(&database);
    insert(&database, &A, 5_000);
    assert!(has(&database, Form::Shown, &B, 1));
}

#[test]
fn a_full_set_makes_the_account_that_holds_the_most_give_up() {
    let (_directory, database) = database();
    plant_total_full(
        &database,
        &[
            (
                A,
                &[
                    (Form::Shown, 1, 10),
                    (Form::Shown, 2, 20),
                    (Form::Shown, 3, 30),
                ],
            ),
            (B, &[(Form::Shown, 1, 1), (Form::Shown, 2, 2)]),
        ],
    );
    insert(&database, &C, 1);
    assert!(
        !has(&database, Form::Shown, &A, 1),
        "the largest holder gives its oldest entry up"
    );
    assert!(has(&database, Form::Shown, &A, 2));
    assert!(has(&database, Form::Shown, &B, 1));
    assert!(has(&database, Form::Shown, &B, 2));
    assert!(
        has(&database, Form::Shown, &C, 1),
        "the payload of the account with the fewest is kept"
    );
}

#[test]
fn of_two_accounts_that_hold_as_many_the_lower_account_gives_up_whatever_the_age_of_its_entries() {
    let (_directory, database) = database();
    plant_total_full(
        &database,
        &[
            (B, &[(Form::Shown, 1, 5), (Form::Shown, 2, 70)]),
            (A, &[(Form::Shown, 1, 50), (Form::Shown, 2, 60)]),
        ],
    );
    insert(&database, &C, 1);
    assert!(!has(&database, Form::Shown, &A, 1));
    assert!(has(&database, Form::Shown, &B, 1));
    assert!(has(&database, Form::Shown, &B, 2));
}

#[test]
fn a_sixteen_way_tie_at_the_total_gives_up_the_lowest_account_and_reads_no_row_of_the_others() {
    let (_directory, database) = database();
    let tied: Vec<AccountBytes> = (1..=16_u8).map(|number| [number; ACCOUNT_ID_LEN]).collect();
    let rows = [(Form::Shown, 1, 10), (Form::Shown, 2, 20)];
    let planted: Vec<Planted<'_>> = tied.iter().map(|account| (*account, &rows[..])).collect();
    plant_total_full(&database, &planted);
    // A row no reader accepts, added after the counts were built: whoever reads the rows of an
    // account deletes it, so a row that is still there was never read.
    let unreadable = |account: &AccountBytes| names::entry_name(Form::Shown, account, &id(9_000));
    database
        .transaction(|transaction| {
            tied.iter().try_for_each(|account| {
                RawRecords::put(transaction, &unreadable(account), &[0x01, 1])
            })
        })
        .expect("plant");

    insert(&database, &[0x20; ACCOUNT_ID_LEN], 1);

    let read = |account: &AccountBytes| {
        RawRecords::get(&database, &unreadable(account))
            .expect("read")
            .is_none()
    };
    assert!(read(&tied[0]), "the rows of the lowest account were read");
    assert!(has(&database, Form::Shown, &tied[0], 2));
    assert!(
        !has(&database, Form::Shown, &tied[0], 1),
        "its oldest entry went"
    );
    for account in &tied[1..] {
        assert!(!read(account), "the rows of {account:?} were read");
        assert!(has(&database, Form::Shown, account, 1));
    }
}

#[test]
fn a_full_set_whose_counts_name_no_account_still_takes_the_insert() {
    let (_directory, database) = database();
    RawRecords::put(
        &database,
        names::TOTAL_NAME,
        &record::encode_total(TOTAL_CAP).expect("total"),
    )
    .expect("total");
    RawRecords::put(
        &database,
        &names::counter_name(&B),
        &record::encode_count(5).expect("count"),
    )
    .expect("count");
    insert(&database, &A, 1);
    assert!(has(&database, Form::Shown, &A, 1));
    let seen = database
        .transaction(|transaction| lookup_bytes(transaction, &A, &id(1)))
        .expect("lookup");
    assert!(seen.is_some());
}

#[test]
fn a_malformed_row_met_while_giving_up_is_deleted_and_taken_off_the_counts() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            for number in 0..u16::try_from(PER_SENDER_CAP).expect("cap") {
                plant(transaction, Form::Shown, &A, number, 100);
            }
            RawRecords::put(
                transaction,
                &names::entry_name(Form::Shown, &A, &id(9_000)),
                &[0x01, 1],
            )
        })
        .expect("plant");
    rebuilt(&database);
    insert(&database, &A, 5_000);
    assert!(!has(&database, Form::Shown, &A, 9_000));
}

#[test]
fn the_rows_an_account_holds_are_listed_and_a_malformed_one_is_deleted_and_taken_off_its_count() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            plant(transaction, Form::Shown, &A, 1, 10);
            RawRecords::put(
                transaction,
                &names::entry_name(Form::Shown, &A, &id(2)),
                &[0x01, 0, 0],
            )?;
            counters::write_in(
                transaction,
                &A,
                Counts {
                    sender: 2,
                    total: 2,
                },
            )
        })
        .expect("plant");
    let rows = database
        .transaction(|transaction| held_by_in(transaction, &A, NOW_MS))
        .expect("rows");
    assert_eq!(rows.len(), 1);
    assert!(
        RawRecords::get(&database, &names::entry_name(Form::Shown, &A, &id(2)))
            .expect("read")
            .is_none()
    );
    let counts = database
        .transaction(|transaction| counters::read_in(transaction, &A, NOW_MS))
        .expect("counts");
    assert_eq!(
        counts,
        Counts {
            sender: 1,
            total: 1
        }
    );
    let marks = database
        .transaction(|transaction| watermark::marks_in(transaction, &A))
        .expect("marks");
    assert_eq!(
        marks.floor(),
        Some(NOW_MS + 3_600_000),
        "the deleted row may have held a shown id: the floor covers it"
    );
}
