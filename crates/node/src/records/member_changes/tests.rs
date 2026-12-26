// SPDX-License-Identifier: AGPL-3.0-only
//! What stays in the table, and what a reader at each place is told.

use super::*;
use crate::records::empty_tables;

fn account(number: i64) -> [u8; ACCOUNT_ID_BYTES] {
    let mut id = [0; ACCOUNT_ID_BYTES];
    id[..8].copy_from_slice(&number.to_be_bytes());
    id
}

/// A database whose table has had the rows 1 to `rows`, each of the account of its
/// number.
fn after_rows(rows: i64) -> Connection {
    let mut database = empty_tables().unwrap();
    let transaction = database.transaction().unwrap();
    for number in 1..=rows {
        record(&transaction, &account(number)).unwrap();
    }
    transaction.commit().unwrap();
    database
}

fn rows(numbers: std::ops::RangeInclusive<i64>) -> News {
    News::Rows(numbers.map(|number| (number, account(number))).collect())
}

#[test]
fn a_reader_gets_the_rows_after_its_place_in_order() {
    let empty = after_rows(0);
    assert_eq!(newest(&empty).unwrap(), 0);
    assert_eq!(after(&empty, 0).unwrap(), News::Rows(Vec::new()));

    let three = after_rows(3);
    assert_eq!(newest(&three).unwrap(), 3);
    assert_eq!(after(&three, 0).unwrap(), rows(1..=3));
    assert_eq!(after(&three, 2).unwrap(), rows(3..=3));
    assert_eq!(after(&three, 3).unwrap(), News::Rows(Vec::new()));
}

#[test]
fn the_newest_rows_stay_and_a_reader_before_them_is_told_of_the_gap() {
    let full = after_rows(KEPT);
    assert_eq!(after(&full, 0).unwrap(), rows(1..=KEPT));

    let over = after_rows(KEPT + 2);
    assert_eq!(newest(&over).unwrap(), KEPT + 2);
    for place in [0, 1] {
        assert_eq!(after(&over, place).unwrap(), News::Gap, "{place}");
    }
    assert_eq!(after(&over, 2).unwrap(), rows(3..=KEPT + 2));
}
