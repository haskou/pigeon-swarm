// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::*;
use crate::database::Database;
use crate::seen_messages::{Insert, insert_in, lookup_bytes, tests::times};

const ACCOUNT: AccountBytes = [0x0A; ACCOUNT_ID_LEN];
const OTHER: AccountBytes = [0x0B; ACCOUNT_ID_LEN];
/// The clock of a test that does not look at it, in unix milliseconds.
const NOW_MS: u64 = 1_000_000;

fn database() -> (tempfile::TempDir, Database) {
    let (_, key, _) = crate::test_fixture::real_keys("seen counters unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = crate::test_fixture::new_database(&directory, &key);
    (directory, database)
}

fn id(number: u16) -> MessageId {
    let mut bytes = [0; MESSAGE_ID_LEN];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn add(database: &Database, account: &AccountBytes, number: u16) {
    let times = times(100 + u64::from(number));
    let value = record::encode_shown(times);
    let added = database
        .transaction(|transaction| {
            insert_in(
                transaction,
                account,
                &id(number),
                Form::Shown,
                (&value, times.sender_time_ms),
                NOW_MS,
            )
        })
        .expect("insert");
    assert_eq!(added, Insert::Added);
}

fn counts(database: &Database, account: &AccountBytes) -> Counts {
    database
        .transaction(|transaction| read_in(transaction, account, NOW_MS))
        .expect("counts")
}

fn count_value(database: &Database, name: &str) -> Option<Vec<u8>> {
    RawRecords::get(database, name)
        .expect("read")
        .map(|value| value.to_vec())
}

#[test]
fn an_empty_set_counts_zero_and_writes_no_record() {
    let (_directory, database) = database();
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 0,
            total: 0
        }
    );
    assert_eq!(count_value(&database, names::TOTAL_NAME), None);
    assert_eq!(count_value(&database, &names::counter_name(&ACCOUNT)), None);
}

#[test]
fn an_insert_moves_the_count_of_its_account_and_of_the_set_up() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    add(&database, &ACCOUNT, 2);
    add(&database, &OTHER, 3);
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 2,
            total: 3
        }
    );
    assert_eq!(
        counts(&database, &OTHER),
        Counts {
            sender: 1,
            total: 3
        }
    );
    assert_eq!(
        count_value(&database, &names::counter_name(&ACCOUNT)),
        Some(vec![0x01, 0, 2])
    );
    assert_eq!(
        count_value(&database, names::TOTAL_NAME),
        Some(vec![0x01, 0, 0, 0, 3])
    );
}

#[test]
fn a_missing_count_of_an_account_with_rows_is_rebuilt_from_them() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    add(&database, &ACCOUNT, 2);
    RawRecords::delete(&database, &names::counter_name(&ACCOUNT)).expect("delete");
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 2,
            total: 2
        }
    );
    assert!(count_value(&database, &names::counter_name(&ACCOUNT)).is_some());
}

#[test]
fn a_missing_total_is_rebuilt_from_the_rows() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    add(&database, &OTHER, 2);
    RawRecords::delete(&database, names::TOTAL_NAME).expect("delete");
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 1,
            total: 2
        }
    );
}

#[test]
fn a_malformed_count_is_rebuilt_never_an_error() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    for damaged in [
        vec![],
        vec![0x01],
        vec![0x02, 0, 1],
        vec![0x01, 0, 0],
        vec![0x01, 0, 1, 0],
    ] {
        RawRecords::put(&database, &names::counter_name(&ACCOUNT), &damaged).expect("plant");
        assert_eq!(
            counts(&database, &ACCOUNT),
            Counts {
                sender: 1,
                total: 1
            },
            "{damaged:?}"
        );
    }
    for damaged in [
        vec![],
        vec![0x01, 0, 0, 0, 0],
        vec![0x01, 0xFF, 0xFF, 0xFF, 0xFF],
    ] {
        RawRecords::put(&database, names::TOTAL_NAME, &damaged).expect("plant");
        assert_eq!(
            counts(&database, &ACCOUNT),
            Counts {
                sender: 1,
                total: 1
            },
            "{damaged:?}"
        );
    }
}

#[test]
fn a_count_above_the_total_is_inconsistent_and_rebuilt() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    RawRecords::put(&database, &names::counter_name(&ACCOUNT), &[0x01, 0, 9]).expect("plant");
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 1,
            total: 1
        }
    );
}

#[test]
fn a_count_that_the_rows_do_not_back_is_corrected_by_the_rebuild() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    RawRecords::put(&database, &names::counter_name(&OTHER), &[0x01, 0, 5]).expect("plant");
    database
        .transaction(|transaction| rebuild_in(transaction, NOW_MS))
        .expect("rebuild");
    assert_eq!(count_value(&database, &names::counter_name(&OTHER)), None);
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 1,
            total: 1
        }
    );
}

#[test]
fn a_rebuild_deletes_a_row_that_is_not_exactly_what_the_writer_writes() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    let bad_value = names::entry_name(Form::Shown, &ACCOUNT, &id(2));
    RawRecords::put(&database, &bad_value, &[0x01, 0]).expect("plant");
    let bad_name = format!("{}x", names::entry_name(Form::Shown, &ACCOUNT, &id(3)));
    RawRecords::put(&database, &bad_name, &record::encode_shown(times(5))).expect("plant");
    database
        .transaction(|transaction| rebuild_in(transaction, NOW_MS))
        .expect("rebuild");
    assert_eq!(count_value(&database, &bad_value), None);
    assert_eq!(count_value(&database, &bad_name), None);
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 1,
            total: 1
        }
    );
}

#[test]
fn forgetting_takes_deleted_entries_off_both_counts_and_removes_a_count_that_reaches_zero() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    add(&database, &ACCOUNT, 2);
    add(&database, &OTHER, 3);
    database
        .transaction(|transaction| {
            RawRecords::delete(transaction, &names::entry_name(Form::Shown, &OTHER, &id(3)))?;
            forget_in(transaction, &[(OTHER, 1)], NOW_MS)
        })
        .expect("forget");
    assert_eq!(count_value(&database, &names::counter_name(&OTHER)), None);
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 2,
            total: 2
        }
    );
}

#[test]
fn forgetting_more_than_a_count_holds_rebuilds_it() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    database
        .transaction(|transaction| forget_in(transaction, &[(ACCOUNT, 4)], NOW_MS))
        .expect("forget");
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 1,
            total: 1
        }
    );
}

/// Plants a row of `OTHER` that is not what the writer writes: a rebuild would delete it, so a
/// call that leaves it alone did not rebuild.
fn plant_damaged_row(database: &Database) -> String {
    let name = names::entry_name(Form::Shown, &OTHER, &id(900));
    RawRecords::put(database, &name, &[0x01, 0, 0]).expect("plant");
    name
}

fn holds_row(database: &Database, name: &str) -> bool {
    RawRecords::get(database, name).expect("read").is_some()
}

#[test]
fn forgetting_nothing_touches_nothing() {
    let (_directory, database) = database();
    let damaged = plant_damaged_row(&database);
    database
        .transaction(|transaction| forget_in(transaction, &[(ACCOUNT, 0)], NOW_MS))
        .expect("forget");
    assert_eq!(count_value(&database, names::TOTAL_NAME), None);
    assert!(
        holds_row(&database, &damaged),
        "no rebuild for a count of zero"
    );
}

#[test]
fn forgetting_what_the_counts_hold_is_a_subtraction_and_never_a_rebuild() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    add(&database, &ACCOUNT, 2);
    add(&database, &ACCOUNT, 3);
    let damaged = plant_damaged_row(&database);
    database
        .transaction(|transaction| {
            RawRecords::delete(
                transaction,
                &names::entry_name(Form::Shown, &ACCOUNT, &id(3)),
            )?;
            forget_in(transaction, &[(ACCOUNT, 1)], NOW_MS)
        })
        .expect("forget");
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 2,
            total: 2
        }
    );
    assert!(holds_row(&database, &damaged), "the counts were consistent");
}

#[test]
fn forgetting_every_entry_removes_both_counts_without_a_rebuild() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    add(&database, &ACCOUNT, 2);
    let damaged = plant_damaged_row(&database);
    database
        .transaction(|transaction| {
            for number in [1, 2] {
                RawRecords::delete(
                    transaction,
                    &names::entry_name(Form::Shown, &ACCOUNT, &id(number)),
                )?;
            }
            forget_in(transaction, &[(ACCOUNT, 2)], NOW_MS)
        })
        .expect("forget");
    assert_eq!(count_value(&database, &names::counter_name(&ACCOUNT)), None);
    assert_eq!(count_value(&database, names::TOTAL_NAME), None);
    assert!(
        holds_row(&database, &damaged),
        "a count that reaches zero is no rebuild"
    );
}

#[test]
fn forgetting_more_than_the_total_holds_rebuilds_it() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    add(&database, &ACCOUNT, 2);
    // The total is below what the account holds: a defect, not a state the writer makes.
    database
        .transaction(|transaction| {
            RawRecords::put(
                transaction,
                names::TOTAL_NAME,
                &record::encode_total(1).expect("total"),
            )?;
            for number in [1, 2] {
                RawRecords::delete(
                    transaction,
                    &names::entry_name(Form::Shown, &ACCOUNT, &id(number)),
                )?;
            }
            forget_in(transaction, &[(ACCOUNT, 2)], NOW_MS)
        })
        .expect("forget");
    assert_eq!(count_value(&database, names::TOTAL_NAME), None);
    assert_eq!(count_value(&database, &names::counter_name(&ACCOUNT)), None);
}

#[test]
fn consistent_counts_are_read_with_no_rebuild_whatever_the_rows_hold() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 1);
    let damaged = plant_damaged_row(&database);
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: 1,
            total: 1
        }
    );
    assert!(holds_row(&database, &damaged), "two point reads, no range");
}

#[test]
fn a_rebuild_counts_an_account_at_the_cap_of_one_sender_at_most() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| {
            for number in 0..=u16::try_from(PER_SENDER_CAP).expect("cap") {
                RawRecords::put(
                    transaction,
                    &names::entry_name(Form::Shown, &ACCOUNT, &id(number)),
                    &record::encode_shown(times(1)),
                )?;
            }
            rebuild_in(transaction, NOW_MS)
        })
        .expect("rebuild");
    assert_eq!(
        counts(&database, &ACCOUNT),
        Counts {
            sender: PER_SENDER_CAP,
            total: PER_SENDER_CAP
        }
    );
}

#[test]
fn the_caps_read_as_full_at_the_cap_and_not_below() {
    assert!(
        !Counts {
            sender: PER_SENDER_CAP - 1,
            total: 5
        }
        .sender_full()
    );
    assert!(
        Counts {
            sender: PER_SENDER_CAP,
            total: PER_SENDER_CAP
        }
        .sender_full()
    );
    assert!(
        !Counts {
            sender: 1,
            total: TOTAL_CAP - 1
        }
        .total_full()
    );
    assert!(
        Counts {
            sender: 1,
            total: TOTAL_CAP
        }
        .total_full()
    );
    assert_eq!(
        Counts {
            sender: 1,
            total: 2
        }
        .grown(),
        Counts {
            sender: 2,
            total: 3
        }
    );
}

#[test]
fn a_lookup_of_an_inserted_entry_finds_it() {
    let (_directory, database) = database();
    add(&database, &ACCOUNT, 7);
    let seen = database
        .transaction(|transaction| lookup_bytes(transaction, &ACCOUNT, &id(7)))
        .expect("lookup");
    assert!(seen.is_some());
}
