// SPDX-License-Identifier: AGPL-3.0-only
//! The names and the writers of the head records in a real database: the head of an account, the
//! count, the heads that read back and the removal by name.

use super::fixtures::{Stranger, entries, entry, listed_keys, plant_request, seen_row_is_stored};
use crate::database::{Database, RawRecords};
use crate::error::{MessageRequestError, StoreError};
use crate::message_requests::{
    RESERVED_PREFIX, RequestHead, count_in, has_head_in, head_in, heads_in, names, remove_head_in,
    write_head_in,
};
use crate::test_fixture::Profile;

fn in_transaction<T>(
    database: &Database,
    run: impl FnOnce(&crate::database::Transaction<'_>) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    database.transaction(run)
}

#[test]
fn the_name_is_the_reserved_prefix_the_family_and_the_lower_case_hex_of_the_account() {
    let account = [0xAB; 32];
    let digits = "ab".repeat(32);
    assert_eq!(
        names::head(&account),
        format!("message-request.v1.a.{digits}")
    );
    assert!(names::head(&account).starts_with(RESERVED_PREFIX));
}

#[test]
fn only_the_computed_name_of_a_head_stands_for_an_account() {
    let account = [0x0F; 32];
    let name = names::head(&account);
    assert_eq!(names::parse_head(&name), Some(account));
    let digits = "0f".repeat(32);
    for other in [
        format!("message-request.v1.a.{}", digits.to_uppercase()),
        format!("message-request.v1.a.{}", &digits[2..]),
        format!("message-request.v1.a.{digits}00"),
        format!("message-request.v1.a.{}g", &digits[1..]),
        format!("message-request.v1.k.{digits}"),
        format!("message-request.v1.a.{digits}."),
        String::from("message-request.v1.a."),
    ] {
        assert_eq!(names::parse_head(&other), None, "{other}");
    }
}

#[test]
fn a_head_is_written_once_and_read_back() {
    let profile = Profile::new();
    let account = Stranger::new(1).bytes();
    let head = RequestHead::new(1_700_000_000, true);
    in_transaction(&profile.database, |transaction| {
        assert_eq!(head_in(transaction, &account)?, None);
        write_head_in(transaction, &account, &head)?;
        assert_eq!(head_in(transaction, &account)?, Some(head));
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_head_is_never_written_over_another() {
    let profile = Profile::new();
    let account = Stranger::new(1).bytes();
    let first = RequestHead::new(10, false);
    let again = in_transaction(&profile.database, |transaction| {
        write_head_in(transaction, &account, &first)?;
        write_head_in(transaction, &account, &RequestHead::new(99, true))
    });
    assert!(matches!(
        again,
        Err(StoreError::MessageRequest(
            MessageRequestError::RequestChanged
        ))
    ));
    let stored = in_transaction(&profile.database, |transaction| {
        head_in(transaction, &account)
    })
    .unwrap();
    assert_eq!(stored, None, "the failed transaction rolled back whole");
    in_transaction(&profile.database, |transaction| {
        write_head_in(transaction, &account, &first)
    })
    .unwrap();
    let again = in_transaction(&profile.database, |transaction| {
        write_head_in(transaction, &account, &RequestHead::new(99, true))
    });
    assert!(again.is_err());
    let kept = in_transaction(&profile.database, |transaction| {
        head_in(transaction, &account)
    })
    .unwrap();
    assert_eq!(kept, Some(first), "the first head is kept as written");
}

#[test]
fn a_head_that_is_not_canonical_is_malformed_and_never_absent() {
    let profile = Profile::new();
    let account = Stranger::new(1).bytes();
    profile
        .database
        .transaction(|transaction| RawRecords::put(transaction, &names::head(&account), &[1, 2, 3]))
        .unwrap();
    let read = in_transaction(&profile.database, |transaction| {
        head_in(transaction, &account)
    });
    assert!(matches!(
        read,
        Err(StoreError::MessageRequest(
            MessageRequestError::RequestMalformed
        ))
    ));
}

#[test]
fn an_account_has_a_request_when_its_head_is_stored_also_a_damaged_one() {
    let profile = Profile::new();
    let [sound, damaged, none] = [1, 2, 3].map(|number| Stranger::new(number).bytes());
    let held = in_transaction(&profile.database, |transaction| {
        write_head_in(transaction, &sound, &RequestHead::new(10, false))?;
        RawRecords::put(transaction, &names::head(&damaged), &[0xFF; 3])?;
        Ok([
            has_head_in(transaction, &sound)?,
            has_head_in(transaction, &damaged)?,
            has_head_in(transaction, &none)?,
        ])
    })
    .unwrap();
    assert_eq!(held, [true, true, false]);
}

#[test]
fn the_count_is_the_number_of_heads_and_the_heads_that_read_back_are_listed() {
    let profile = Profile::new();
    let database = &profile.database;
    let accounts: Vec<Stranger> = (1..=3).map(Stranger::new).collect();
    for (index, stranger) in accounts.iter().enumerate() {
        let first_seen = 100 + u64::try_from(index).unwrap();
        plant_request(database, stranger, first_seen, false, &[]);
    }
    let (count, heads) = in_transaction(database, |transaction| {
        Ok::<_, StoreError>((count_in(transaction)?, heads_in(transaction)?))
    })
    .unwrap();
    assert_eq!(count, 3);
    assert_eq!(heads.len(), 3);
    let mut listed: Vec<_> = heads.iter().map(|head| *head.account()).collect();
    let mut planted: Vec<_> = accounts.iter().map(Stranger::bytes).collect();
    listed.sort_unstable();
    planted.sort_unstable();
    assert_eq!(listed, planted);
}

#[test]
fn a_damaged_head_is_counted_but_never_offered_as_a_victim() {
    let profile = Profile::new();
    let database = &profile.database;
    let (sound, damaged) = (Stranger::new(1), Stranger::new(2));
    plant_request(database, &sound, 100, false, &[]);
    plant_request(database, &damaged, 50, false, &[]);
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::head(&damaged.bytes()), &[9; 4])
        })
        .unwrap();
    let (count, heads) = in_transaction(database, |transaction| {
        Ok::<_, StoreError>((count_in(transaction)?, heads_in(transaction)?))
    })
    .unwrap();
    assert_eq!(count, 2, "a damaged head still holds its slot");
    assert_eq!(heads.len(), 1);
    assert_eq!(*heads[0].account(), sound.bytes());
}

#[test]
fn a_head_name_that_is_not_the_computed_one_is_counted_and_never_offered() {
    let profile = Profile::new();
    let database = &profile.database;
    let digits = "AB".repeat(32);
    database
        .transaction(|transaction| {
            RawRecords::put(
                transaction,
                &format!("message-request.v1.a.{digits}"),
                &RequestHead::new(1, false).encode(),
            )
        })
        .unwrap();
    let (count, heads) = in_transaction(database, |transaction| {
        Ok::<_, StoreError>((count_in(transaction)?, heads_in(transaction)?))
    })
    .unwrap();
    assert_eq!((count, heads.len()), (1, 0));
}

#[test]
fn the_removal_by_name_takes_a_damaged_head_and_leaves_the_list_the_rows_and_the_other_accounts() {
    let profile = Profile::new();
    let database = &profile.database;
    let (gone, kept) = (Stranger::new(1), Stranger::new(2));
    plant_request(database, &gone, 10, false, &entries(2));
    plant_request(database, &kept, 20, false, &[entry(9)]);
    database
        .transaction(|transaction| {
            RawRecords::put(transaction, &names::head(&gone.bytes()), &[0xFF; 3])
        })
        .unwrap();
    in_transaction(database, |transaction| {
        remove_head_in(transaction, &gone.bytes())
    })
    .unwrap();
    assert!(database.get(&names::head(&gone.bytes())).unwrap().is_none());
    assert!(database.get(&names::head(&kept.bytes())).unwrap().is_some());
    assert_eq!(listed_keys(database, &gone.bytes()).len(), 2);
    assert_eq!(listed_keys(database, &kept.bytes()).len(), 1);
    assert!(
        seen_row_is_stored(database, &entries(1)[0]),
        "the seen rows are not the removal's"
    );
}
