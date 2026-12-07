// SPDX-License-Identifier: AGPL-3.0-only
//! The records of the watermark module on a real database: the advance of a watermark and of the
//! floor, the strict readers, the count and its rebuild, the fold of a full set and the plan of the
//! sweep.

use pigeon_core::seen_messages::watermark::FOLD_BATCH;
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::*;
use crate::database::Database;
use crate::error::SeenMessageError;

const ACCOUNT: AccountBytes = [0x0A; ACCOUNT_ID_LEN];
const OTHER: AccountBytes = [0x0B; ACCOUNT_ID_LEN];
const NINETY_DAYS_MS: u64 = 90 * 24 * 3_600 * 1_000;

fn database() -> (tempfile::TempDir, Database) {
    let (_, key, _) = crate::test_fixture::real_keys("seen watermark unit test password");
    let directory = tempfile::tempdir().expect("directory");
    let (_, database) = crate::test_fixture::new_database(&directory, &key);
    (directory, database)
}

fn malformed_error() -> StoreError {
    StoreError::SeenMessage(SeenMessageError::SeenMessageMalformed)
}

fn raise(database: &Database, account: &AccountBytes, sender_time_ms: u64) {
    database
        .transaction(|transaction| raise_account_in(transaction, account, sender_time_ms))
        .expect("raise");
}

fn raise_the_floor(database: &Database, sender_time_ms: u64) -> Option<u64> {
    database
        .transaction(|transaction| raise_floor_in(transaction, sender_time_ms))
        .expect("raise the floor")
}

fn marks(database: &Database, account: &AccountBytes) -> Result<Marks, StoreError> {
    database.transaction(|transaction| marks_in(transaction, account))
}

fn watermark(database: &Database, account: &AccountBytes) -> Option<u64> {
    marks(database, account).expect("marks").account()
}

fn floor(database: &Database) -> Option<u64> {
    marks(database, &ACCOUNT).expect("marks").floor()
}

/// The count of the watermarks as the record stores it.
fn stored_count_of(database: &Database) -> Option<usize> {
    RawRecords::get(database, names::MARK_COUNT_NAME)
        .expect("read")
        .map(|value| record::decode_mark_count(&value).expect("a valid count"))
}

fn put_raw(database: &Database, name: &str, value: &[u8]) {
    RawRecords::put(database, name, value).expect("plant");
}

/// The account whose bytes are `index` big endian, left-padded.
fn account_of(index: u32) -> AccountBytes {
    let mut account = [0; ACCOUNT_ID_LEN];
    account[ACCOUNT_ID_LEN - 4..].copy_from_slice(&index.to_be_bytes());
    account
}

/// Plants `count` watermarks, the account `index` at `first + index` milliseconds, with the
/// count record that is right for them unless `with_count` is false.
fn plant_marks(database: &Database, count: u32, first: u64, with_count: bool) {
    database
        .transaction(|transaction| {
            for index in 0..count {
                RawRecords::put(
                    transaction,
                    &names::watermark_name(&account_of(index)),
                    &record::encode_mark(first + u64::from(index))?,
                )?;
            }
            if with_count {
                write_count(transaction, usize::try_from(count).expect("count"))?;
            }
            Ok::<_, StoreError>(())
        })
        .expect("plant");
}

fn watermark_names(database: &Database) -> Vec<String> {
    RawRecords::names_with_prefix(database, names::WATERMARK_PREFIX).expect("names")
}

#[test]
fn a_cap_eviction_writes_the_watermark_of_its_account_and_counts_it() {
    let (_directory, database) = database();
    assert_eq!(watermark(&database, &ACCOUNT), None);
    assert_eq!(stored_count_of(&database), None);

    raise(&database, &ACCOUNT, 5_000);

    assert_eq!(watermark(&database, &ACCOUNT), Some(5_000));
    assert_eq!(watermark(&database, &OTHER), None);
    assert_eq!(stored_count_of(&database), Some(1));
}

#[test]
fn a_watermark_is_raised_and_never_lowered() {
    let (_directory, database) = database();
    raise(&database, &ACCOUNT, 5_000);
    raise(&database, &ACCOUNT, 3_000);
    assert_eq!(watermark(&database, &ACCOUNT), Some(5_000));
    raise(&database, &ACCOUNT, 5_000);
    assert_eq!(watermark(&database, &ACCOUNT), Some(5_000));
    raise(&database, &ACCOUNT, 9_000);
    assert_eq!(watermark(&database, &ACCOUNT), Some(9_000));
    assert_eq!(stored_count_of(&database), Some(1), "one account, one mark");
}

#[test]
fn an_entry_the_floor_covers_writes_no_watermark_and_one_above_it_does() {
    let (_directory, database) = database();
    raise_the_floor(&database, 8_000);
    raise(&database, &ACCOUNT, 8_000);
    raise(&database, &ACCOUNT, 7_999);
    assert_eq!(watermark(&database, &ACCOUNT), None);
    assert_eq!(stored_count_of(&database), None);
    raise(&database, &ACCOUNT, 8_001);
    assert_eq!(watermark(&database, &ACCOUNT), Some(8_001));
    assert_eq!(stored_count_of(&database), Some(1));
}

#[test]
fn a_time_of_zero_writes_no_watermark_and_no_floor() {
    let (_directory, database) = database();
    raise(&database, &ACCOUNT, 0);
    assert_eq!(raise_the_floor(&database, 0), None);
    assert_eq!(
        marks(&database, &ACCOUNT),
        Ok(Marks {
            account: None,
            floor: None
        })
    );
    assert_eq!(watermark_names(&database), Vec::<String>::new());
}

#[test]
fn the_floor_is_raised_and_never_lowered() {
    let (_directory, database) = database();
    assert_eq!(raise_the_floor(&database, 4_000), Some(4_000));
    assert_eq!(raise_the_floor(&database, 2_000), Some(4_000));
    assert_eq!(raise_the_floor(&database, 4_000), Some(4_000));
    assert_eq!(raise_the_floor(&database, 6_000), Some(6_000));
    assert_eq!(floor(&database), Some(6_000));
}

#[test]
fn the_threshold_of_an_account_is_the_larger_of_its_watermark_and_the_floor() {
    let (_directory, database) = database();
    raise(&database, &ACCOUNT, 5_000);
    raise_the_floor(&database, 3_000);
    assert_eq!(marks(&database, &ACCOUNT).unwrap().threshold(), Some(5_000));
    raise_the_floor(&database, 7_000);
    assert_eq!(marks(&database, &ACCOUNT).unwrap().threshold(), Some(7_000));
    assert_eq!(marks(&database, &OTHER).unwrap().threshold(), Some(7_000));
}

#[test]
fn a_watermark_or_a_floor_that_is_not_what_the_writer_writes_is_malformed_never_no_mark() {
    let (_directory, database) = database();
    let name = names::watermark_name(&ACCOUNT);
    for value in [
        vec![],
        vec![0x01; 8],
        vec![0x01; 10],
        vec![0x02, 0, 0, 0, 0, 0, 0, 0, 5],
        vec![0x01, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        put_raw(&database, &name, &value);
        assert_eq!(
            marks(&database, &ACCOUNT),
            Err(malformed_error()),
            "{value:?}"
        );
    }
    RawRecords::delete(&database, &name).expect("delete");
    for value in [
        vec![0x01; 8],
        vec![0x00; 9],
        vec![0x01, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        put_raw(&database, names::FLOOR_NAME, &value);
        assert_eq!(
            marks(&database, &ACCOUNT),
            Err(malformed_error()),
            "{value:?}"
        );
    }
}

#[test]
fn a_damaged_watermark_makes_the_raise_an_error_and_writes_nothing() {
    let (_directory, database) = database();
    let name = names::watermark_name(&ACCOUNT);
    put_raw(&database, &name, &[0x01, 1]);
    let result = database.transaction(|transaction| raise_account_in(transaction, &ACCOUNT, 9));
    assert_eq!(result, Err(malformed_error()));
    assert_eq!(
        RawRecords::get(&database, &name)
            .unwrap()
            .map(|value| value.to_vec()),
        Some(vec![0x01, 1])
    );
}

#[test]
fn a_missing_count_beside_watermarks_is_rebuilt_in_the_transaction_of_the_next_one() {
    let (_directory, database) = database();
    plant_marks(&database, 3, 1_000, false);
    assert_eq!(stored_count_of(&database), None);

    raise(&database, &ACCOUNT, 9_000);

    assert_eq!(stored_count_of(&database), Some(4));
}

#[test]
fn a_damaged_count_is_rebuilt_from_the_rows_a_damaged_watermark_stays_and_counts_and_a_row_with_no_name_goes()
 {
    let (_directory, database) = database();
    plant_marks(&database, 3, 1_000, false);
    put_raw(
        &database,
        names::MARK_COUNT_NAME,
        &[0x01, 0xFF, 0xFF, 0xFF, 0xFF],
    );
    let bad_value = names::watermark_name(&account_of(50));
    put_raw(&database, &bad_value, &[0x01, 2]);
    let bad_name = format!("{}x", names::watermark_name(&account_of(51)));
    put_raw(&database, &bad_name, &record::encode_mark(5).unwrap());

    raise(&database, &ACCOUNT, 9_000);

    assert_eq!(
        stored_count_of(&database),
        Some(5),
        "three, the damaged one and the new one"
    );
    assert!(
        RawRecords::get(&database, &bad_value).unwrap().is_some(),
        "a mark is never deleted for being damaged"
    );
    assert_eq!(RawRecords::get(&database, &bad_name).unwrap(), None);
}

#[test]
fn a_missing_count_beside_no_watermark_is_zero_and_the_first_one_makes_it_one() {
    let (_directory, database) = database();
    raise(&database, &ACCOUNT, 9_000);
    assert_eq!(stored_count_of(&database), Some(1));
    assert_eq!(watermark_names(&database).len(), 1);
}

#[test]
fn the_insert_of_watermark_number_65537_folds_the_4096_smallest_into_the_floor() {
    let (_directory, database) = database();
    plant_marks(&database, 65_536, 1_000, true);

    raise(&database, &account_of(70_000), 2_000_000);

    let folded = u64::try_from(FOLD_BATCH).unwrap();
    let batch = u32::try_from(FOLD_BATCH).unwrap();
    assert_eq!(floor(&database), Some(1_000 + folded - 1));
    assert_eq!(stored_count_of(&database), Some(65_536 - FOLD_BATCH + 1));
    assert_eq!(watermark_names(&database).len(), 65_536 - FOLD_BATCH + 1);
    assert_eq!(
        watermark(&database, &account_of(0)),
        None,
        "the smallest went"
    );
    assert_eq!(
        watermark(&database, &account_of(batch - 1)),
        None,
        "the 4 096th smallest went"
    );
    assert_eq!(
        watermark(&database, &account_of(batch)),
        Some(1_000 + folded),
        "the next one stays"
    );
    assert_eq!(watermark(&database, &account_of(70_000)), Some(2_000_000));
}

#[test]
fn the_insert_of_watermark_number_65536_folds_nothing() {
    let (_directory, database) = database();
    plant_marks(&database, 65_535, 1_000, true);

    raise(&database, &account_of(70_000), 2_000_000);

    assert_eq!(floor(&database), None);
    assert_eq!(stored_count_of(&database), Some(65_536));
    assert_eq!(watermark(&database, &account_of(0)), Some(1_000));
}

#[test]
fn a_new_watermark_that_the_fold_covers_is_not_written_and_the_fold_still_happened() {
    let (_directory, database) = database();
    plant_marks(&database, 65_536, 10_000, true);

    // Below the 4 096th smallest watermark: the floor the fold makes covers it.
    raise(&database, &account_of(70_000), 10_100);

    assert_eq!(floor(&database), Some(10_000 + 4_095));
    assert_eq!(watermark(&database, &account_of(70_000)), None);
    assert_eq!(stored_count_of(&database), Some(65_536 - FOLD_BATCH));
}

#[test]
fn a_full_set_raises_the_watermark_of_an_account_that_has_one_without_a_fold() {
    let (_directory, database) = database();
    plant_marks(&database, 65_536, 1_000, true);

    raise(&database, &account_of(5), 9_000_000);

    assert_eq!(watermark(&database, &account_of(5)), Some(9_000_000));
    assert_eq!(floor(&database), None);
    assert_eq!(stored_count_of(&database), Some(65_536));
}

/// The accounts of `plan.prune`, as numbers.
fn pruned(plan: &Plan) -> Vec<u32> {
    plan.prune
        .iter()
        .map(|account| {
            u32::from_be_bytes(
                account[ACCOUNT_ID_LEN - 4..]
                    .try_into()
                    .expect("four bytes"),
            )
        })
        .collect()
}

#[test]
fn the_plan_folds_a_watermark_at_the_age_of_an_entry_and_not_a_millisecond_younger() {
    let (_directory, database) = database();
    let now = 3 * NINETY_DAYS_MS;
    for (index, time) in [(1, now - NINETY_DAYS_MS), (2, now - NINETY_DAYS_MS + 1)] {
        put_raw(
            &database,
            &names::watermark_name(&account_of(index)),
            &record::encode_mark(time).unwrap(),
        );
    }

    let plan = database
        .transaction(|transaction| plan_in(transaction, now))
        .expect("plan");

    assert_eq!(plan.floor_ms, Some(now - NINETY_DAYS_MS));
    assert_eq!(pruned(&plan), [1]);
}

#[test]
fn the_plan_prunes_every_watermark_the_floor_covers_and_none_above_it() {
    let (_directory, database) = database();
    raise_the_floor(&database, 5_000);
    plant_marks(&database, 3, 4_999, true);

    let plan = database
        .transaction(|transaction| plan_in(transaction, 6_000))
        .expect("plan");

    assert_eq!(plan.floor_ms, Some(5_000));
    assert_eq!(pruned(&plan), [0, 1]);
}

#[test]
fn the_plan_of_a_set_without_marks_is_empty() {
    let (_directory, database) = database();
    let plan = database
        .transaction(|transaction| plan_in(transaction, u64::MAX))
        .expect("plan");
    assert_eq!(plan.floor_ms, None);
    assert_eq!(plan.prune, Vec::<AccountBytes>::new());
}

#[test]
fn the_plan_of_a_damaged_floor_is_the_error_of_the_point_read_and_deletes_nothing() {
    let (_directory, database) = database();
    put_raw(&database, names::FLOOR_NAME, &[0x01, 1]);

    let plan = database.transaction(|transaction| plan_in(transaction, 8_000));

    assert!(matches!(plan, Err(error) if error == malformed_error()));
    assert!(
        RawRecords::get(&database, names::FLOOR_NAME)
            .unwrap()
            .is_some()
    );
}

#[test]
fn the_plan_counts_a_damaged_watermark_and_neither_folds_nor_deletes_it() {
    let (_directory, database) = database();
    let damaged = names::watermark_name(&account_of(1));
    put_raw(&database, &damaged, &[0x01]);
    plant_marks(&database, 1, 7_000, false);

    let plan = database
        .transaction(|transaction| plan_in(transaction, 8_000))
        .expect("plan");

    assert_eq!(plan.floor_ms, None);
    assert_eq!(plan.prune, Vec::<AccountBytes>::new());
    assert!(RawRecords::get(&database, &damaged).unwrap().is_some());
    assert_eq!(watermark_names(&database).len(), 2);
    assert_eq!(stored_count_of(&database), Some(2));
}

#[test]
fn the_plan_rewrites_a_count_that_reads_back_and_is_wrong_from_the_rows() {
    let (_directory, database) = database();
    plant_marks(&database, 3, 7_000, false);
    put_raw(
        &database,
        names::MARK_COUNT_NAME,
        &record::encode_mark_count(7).unwrap(),
    );

    database
        .transaction(|transaction| plan_in(transaction, 8_000))
        .expect("plan");

    assert_eq!(stored_count_of(&database), Some(3));
}

#[test]
fn an_insert_trusts_a_count_that_reads_back_and_the_sweep_plan_checks_it() {
    let (_directory, database) = database();
    plant_marks(&database, 3, 7_000, false);
    put_raw(
        &database,
        names::MARK_COUNT_NAME,
        &record::encode_mark_count(7).unwrap(),
    );

    raise(&database, &ACCOUNT, 90_000);

    assert_eq!(
        stored_count_of(&database),
        Some(8),
        "the readable count is trusted"
    );
}

#[test]
fn the_repair_writes_the_repaired_mark_over_a_damaged_floor_and_a_damaged_watermark() {
    let (_directory, database) = database();
    plant_marks(&database, 2, 7_000, true);
    put_raw(&database, names::FLOOR_NAME, &[0x01, 1]);
    put_raw(&database, &names::watermark_name(&account_of(1)), &[0x01]);
    let nameless = format!("{}x", names::watermark_name(&account_of(9)));
    put_raw(&database, &nameless, &record::encode_mark(5).unwrap());
    let now_ms = 50_000_000;

    database
        .transaction(|transaction| repair_in(transaction, now_ms))
        .expect("repair");

    let repaired = now_ms + 3_600_000;
    assert_eq!(floor(&database), Some(repaired));
    assert_eq!(watermark(&database, &account_of(1)), Some(repaired));
    assert_eq!(
        watermark(&database, &account_of(0)),
        Some(7_000),
        "a readable mark is not touched"
    );
    assert_eq!(RawRecords::get(&database, &nameless).unwrap(), None);
}

#[test]
fn a_range_read_that_met_a_damaged_watermark_leaves_it_where_it_is() {
    let (_directory, database) = database();
    plant_marks(&database, 65_536, 1_000, true);
    let damaged = names::watermark_name(&account_of(5));
    put_raw(&database, &damaged, &[0x01]);

    raise(&database, &account_of(70_000), 2_000_000);

    assert!(
        RawRecords::get(&database, &damaged).unwrap().is_some(),
        "the fold did not delete it"
    );
    let folded = u64::try_from(FOLD_BATCH).unwrap();
    assert_eq!(
        floor(&database),
        Some(1_000 + folded),
        "the 4 096 smallest readable marks, the damaged one skipped"
    );
    assert_eq!(
        stored_count_of(&database),
        Some(65_536 - FOLD_BATCH + 1),
        "the damaged one counts, the new one is added"
    );
}

#[test]
fn a_lost_entry_raises_the_floor_to_the_repaired_mark_and_a_kept_one_does_not() {
    let (_directory, database) = database();
    database
        .transaction(|transaction| lost_in(transaction, 0, 4_000_000))
        .expect("none lost");
    assert_eq!(floor(&database), None);

    database
        .transaction(|transaction| lost_in(transaction, 2, 4_000_000))
        .expect("lost");

    assert_eq!(floor(&database), Some(4_000_000 + 3_600_000));
}

#[test]
fn a_chunk_raises_the_floor_and_deletes_the_covered_watermarks_and_takes_them_off_the_count() {
    let (_directory, database) = database();
    plant_marks(&database, 3, 1_000, true);
    let chunk = [account_of(0), account_of(1)];

    let removed = database
        .transaction(|transaction| apply_chunk_in(transaction, &chunk, Some(1_001)))
        .expect("chunk");

    assert_eq!(removed, 2);
    assert_eq!(floor(&database), Some(1_001));
    assert_eq!(stored_count_of(&database), Some(1));
    assert_eq!(watermark(&database, &account_of(2)), Some(1_002));
}

#[test]
fn a_count_that_covers_what_a_chunk_deletes_is_taken_off_and_not_rebuilt() {
    let (_directory, database) = database();
    plant_marks(&database, 3, 1_000, false);
    // The count says five while the rows are three: a count that covers the two deleted rows is
    // trusted and lowered by them; only one that does not is rebuilt from the rows.
    put_raw(
        &database,
        names::MARK_COUNT_NAME,
        &record::encode_mark_count(5).unwrap(),
    );
    let chunk = [account_of(0), account_of(1)];

    database
        .transaction(|transaction| apply_chunk_in(transaction, &chunk, Some(5_000)))
        .expect("chunk");

    assert_eq!(stored_count_of(&database), Some(3));
}

#[test]
fn a_chunk_keeps_a_watermark_that_was_raised_after_the_listing() {
    let (_directory, database) = database();
    plant_marks(&database, 2, 1_000, true);
    raise(&database, &account_of(0), 50_000);
    let chunk = [account_of(0), account_of(1)];

    let removed = database
        .transaction(|transaction| apply_chunk_in(transaction, &chunk, Some(2_000)))
        .expect("chunk");

    assert_eq!(removed, 1);
    assert_eq!(watermark(&database, &account_of(0)), Some(50_000));
    assert_eq!(watermark(&database, &account_of(1)), None);
    assert_eq!(stored_count_of(&database), Some(1));
}

#[test]
fn a_chunk_over_a_watermark_that_is_gone_deletes_nothing() {
    let (_directory, database) = database();
    let removed = database
        .transaction(|transaction| apply_chunk_in(transaction, &[ACCOUNT], Some(2_000)))
        .expect("chunk");
    assert_eq!(removed, 0);
    assert_eq!(floor(&database), Some(2_000));
}

#[test]
fn a_chunk_leaves_a_value_that_is_no_longer_a_watermark_where_it_is() {
    let (_directory, database) = database();
    plant_marks(&database, 1, 9_000, true);
    put_raw(&database, &names::watermark_name(&OTHER), &[0x01]);

    let removed = database
        .transaction(|transaction| apply_chunk_in(transaction, &[OTHER], None))
        .expect("chunk");

    assert_eq!(removed, 0);
    assert_eq!(watermark_names(&database).len(), 2);
}

#[test]
fn a_count_below_what_a_chunk_deletes_is_rebuilt_from_the_rows() {
    let (_directory, database) = database();
    plant_marks(&database, 3, 1_000, false);
    put_raw(
        &database,
        names::MARK_COUNT_NAME,
        &record::encode_mark_count(1).unwrap(),
    );
    let chunk = [account_of(0), account_of(1)];

    database
        .transaction(|transaction| apply_chunk_in(transaction, &chunk, Some(5_000)))
        .expect("chunk");

    assert_eq!(stored_count_of(&database), Some(1));
}
