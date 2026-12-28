// SPDX-License-Identifier: AGPL-3.0-only
//! The records of the set through the public API: what an insert, a lookup, a settle and an owe do,
//! per account, in one transaction and across a restart.

use pigeon_crypto::hex;
use pigeon_store::seen_messages::{
    Insert, Seen, insert_shown_in, lookup_in, owe_in, owed_in, owed_row_name, settle_in,
    shown_row_name,
};

use super::support::{account_a, account_b, id, owe, owed, seen, show, shown};
use crate::shared::Profile;

#[test]
fn an_id_that_was_never_inserted_is_not_seen() {
    let profile = Profile::new();
    assert_eq!(seen(&profile.database, &account_a(), 1), None);
}

#[test]
fn an_inserted_id_is_seen_with_the_time_it_was_first_seen() {
    let profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 1_234));
    assert_eq!(seen(&profile.database, &account_a(), 1), Some(shown(1_234)));
}

#[test]
fn a_lookup_gives_the_first_seen_time_and_the_sender_time_of_either_form() {
    let profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 1_234));
    assert!(owe(&profile.database, &account_a(), 2, 5_678));

    let shown = seen(&profile.database, &account_a(), 1).unwrap();
    assert_eq!(
        (shown.first_seen(), shown.sender_time_ms()),
        (1_234, 1_234_000)
    );
    let owed = seen(&profile.database, &account_a(), 2).unwrap();
    assert_eq!(
        (owed.first_seen(), owed.sender_time_ms()),
        (5_678, 5_678_000)
    );
}

#[test]
fn a_second_insert_of_an_id_writes_nothing_and_says_so() {
    let profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 10));
    assert!(!show(&profile.database, &account_a(), 1, 99));
    assert_eq!(seen(&profile.database, &account_a(), 1), Some(shown(10)));
}

#[test]
fn an_id_present_in_the_other_form_is_a_duplicate_of_either_insert() {
    let profile = Profile::new();
    assert!(owe(&profile.database, &account_a(), 1, 10));
    assert!(!show(&profile.database, &account_a(), 1, 20));
    assert!(show(&profile.database, &account_a(), 2, 10));
    assert!(!owe(&profile.database, &account_a(), 2, 20));
}

#[test]
fn the_same_id_from_another_account_is_another_entry() {
    let profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 10));
    assert_eq!(seen(&profile.database, &account_b(), 1), None);
    assert!(show(&profile.database, &account_b(), 1, 20));
    assert_eq!(seen(&profile.database, &account_a(), 1), Some(shown(10)));
}

#[test]
fn a_lookup_sees_the_insert_of_its_own_transaction_and_a_rollback_leaves_nothing() {
    let profile = Profile::new();
    let rolled_back: Result<(), pigeon_store::error::StoreError> =
        profile.database.transaction(|transaction| {
            assert_eq!(
                insert_shown_in(transaction, &account_a(), &id(1), 5, 5_000)?,
                Insert::Added
            );
            assert!(lookup_in(transaction, &account_a(), &id(1))?.is_some());
            Err(pigeon_store::error::StoreError::ReservedRecordName)
        });
    assert!(rolled_back.is_err());
    assert_eq!(seen(&profile.database, &account_a(), 1), None);
}

#[test]
fn an_owed_entry_remembers_the_device_and_settles_into_a_shown_one_with_the_same_time() {
    let profile = Profile::new();
    assert!(owe(&profile.database, &account_a(), 1, 77));
    assert_eq!(
        seen(&profile.database, &account_a(), 1),
        Some(Seen::Owed(owed(77)))
    );
    let settled = profile
        .database
        .transaction(|transaction| settle_in(transaction, &account_a(), &id(1), &[1]))
        .unwrap();
    assert!(settled);
    assert_eq!(seen(&profile.database, &account_a(), 1), Some(shown(77)));
    let again = profile
        .database
        .transaction(|transaction| settle_in(transaction, &account_a(), &id(1), &[1]))
        .unwrap();
    assert!(!again, "a shown entry has nothing to settle");
}

#[test]
fn a_settle_for_one_network_leaves_an_entry_owed_in_another() {
    let profile = Profile::new();
    let settle = |network: &[u8]| {
        profile
            .database
            .transaction(|transaction| settle_in(transaction, &account_a(), &id(1), network))
            .unwrap()
    };
    let row = || {
        let name = owed_row_name(&account_a(), &id(1));
        profile.database.get(&name).unwrap()
    };
    assert!(owe(&profile.database, &account_a(), 1, 77));
    let before = row();
    assert!(before.is_some());

    assert!(!settle(&[2]), "it is owed in the network 1");

    assert_eq!(row(), before);
    assert_eq!(
        seen(&profile.database, &account_a(), 1),
        Some(Seen::Owed(owed(77)))
    );
    assert!(settle(&[1]));
    assert_eq!(seen(&profile.database, &account_a(), 1), Some(shown(77)));
}

#[test]
fn a_shown_entry_is_owed_again_with_the_same_time_and_a_missing_one_is_not() {
    let profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 31));
    let owed_now = profile
        .database
        .transaction(|transaction| {
            owe_in(
                transaction,
                &account_a(),
                &id(1),
                *owed(0).device_key_hash(),
                owed(0).device_id(),
                owed(0).network(),
            )
        })
        .unwrap();
    assert!(owed_now);
    assert_eq!(
        seen(&profile.database, &account_a(), 1),
        Some(Seen::Owed(owed(31)))
    );
    let none = profile
        .database
        .transaction(|transaction| {
            owe_in(
                transaction,
                &account_a(),
                &id(9),
                [0; 32],
                owed(0).device_id(),
                &[1],
            )
        })
        .unwrap();
    assert!(!none);
}

#[test]
fn the_owed_entries_of_an_account_are_listed_in_name_order_and_no_other_accounts() {
    let profile = Profile::new();
    for number in [5, 2, 9] {
        assert!(owe(&profile.database, &account_a(), number, 10));
    }
    assert!(owe(&profile.database, &account_b(), 1, 10));
    assert!(show(&profile.database, &account_b(), 2, 10));
    let listed = profile
        .database
        .transaction(|transaction| owed_in(transaction, &account_a(), 1_000_000))
        .unwrap();
    let ids: Vec<_> = listed.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, vec![id(2), id(5), id(9)]);
}

#[test]
fn the_entries_are_still_there_after_a_restart() {
    let mut profile = Profile::new();
    assert!(show(&profile.database, &account_a(), 1, 10));
    assert!(owe(&profile.database, &account_a(), 2, 20));
    profile.restart();
    assert_eq!(seen(&profile.database, &account_a(), 1), Some(shown(10)));
    assert_eq!(
        seen(&profile.database, &account_a(), 2),
        Some(Seen::Owed(owed(20)))
    );
}

#[test]
fn the_names_of_the_rows_are_the_family_the_form_the_account_and_the_id_in_fixed_width_hex() {
    let account = account_a();
    let (account_hex, id_hex) = (
        hex::encode(account.as_bytes()),
        hex::encode(id(0x0102).as_bytes()),
    );

    assert_eq!(
        shown_row_name(&account, &id(0x0102)),
        format!("seen-message.v1.s.{account_hex}.{id_hex}")
    );
    assert_eq!(
        owed_row_name(&account, &id(0x0102)),
        format!("seen-message.v1.o.{account_hex}.{id_hex}")
    );
}

#[test]
fn the_first_seen_time_of_an_entry_is_the_one_its_form_holds() {
    assert_eq!(shown(77).first_seen(), 77);
    assert_eq!(Seen::Owed(owed(88)).first_seen(), 88);
    assert_ne!(shown(77).first_seen(), 0);
}
