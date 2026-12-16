// SPDX-License-Identifier: AGPL-3.0-only
//! Loading and replacing a contact: restart, compare-and-swap, pins and stale reads.

use super::support::{
    ALICE_SEED, BOB_SEED, Holding, Profile, account_of, assert_holds, contact, contact_of, stored,
};
use pigeon_store::contacts::{load, replace};
use pigeon_store::error::{ContactError, StoreError};

#[test]
fn a_profile_with_no_contact_loads_none() {
    let profile = Profile::new();
    let (alice, _) = account_of(ALICE_SEED);
    assert!(load(&profile.database, &alice).unwrap().is_none());
}

#[test]
fn a_contact_loads_back_after_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    replace(
        &profile.database,
        &alice,
        None,
        &contact(&pin, (2, b"doc v2"), (4, b"list v4")),
    )
    .unwrap();

    profile.restart();

    assert_holds(&profile.database, &alice, (2, b"doc v2"), (4, b"list v4"));
    assert_eq!(
        stored(&profile.database, &alice).identity_pq().as_bytes(),
        pin.as_bytes()
    );
}

#[test]
fn contacts_of_two_accounts_are_kept_apart() {
    let profile = Profile::new();
    let ((alice, alice_pin), (bob, bob_pin)) = (account_of(ALICE_SEED), account_of(BOB_SEED));
    replace(
        &profile.database,
        &alice,
        None,
        &contact(&alice_pin, (1, b"alice doc"), (1, b"alice list")),
    )
    .unwrap();
    replace(
        &profile.database,
        &bob,
        None,
        &contact(&bob_pin, (7, b"bob doc"), (9, b"bob list")),
    )
    .unwrap();

    assert_holds(
        &profile.database,
        &alice,
        (1, b"alice doc"),
        (1, b"alice list"),
    );
    assert_holds(&profile.database, &bob, (7, b"bob doc"), (9, b"bob list"));
}

#[test]
fn a_newer_contact_replaces_the_stored_one_whole() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();

    replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"doc v2"), (3, b"list v3")),
    )
    .unwrap();

    assert_holds(&profile.database, &alice, (2, b"doc v2"), (3, b"list v3"));
}

#[test]
fn one_record_may_move_forward_while_the_other_stays() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();

    replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (1, b"doc v1"), (2, b"list v2")),
    )
    .unwrap();

    assert_holds(&profile.database, &alice, (1, b"doc v1"), (2, b"list v2"));
}

#[test]
fn the_same_contact_again_is_accepted() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (2, b"doc"), (2, b"list"));
    replace(&profile.database, &alice, None, &first).unwrap();

    replace(&profile.database, &alice, Some(&first), &first).unwrap();

    assert_holds(&profile.database, &alice, (2, b"doc"), (2, b"list"));
}

#[test]
fn an_older_contact_is_refused_and_the_stored_one_stays() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = contact(&pin, (5, b"doc v5"), (5, b"list v5"));
    replace(&profile.database, &alice, None, &held).unwrap();

    for older in [
        contact(&pin, (4, b"doc v4"), (5, b"list v5")),
        contact(&pin, (5, b"doc v5"), (4, b"list v4")),
        contact(&pin, (6, b"doc v6"), (4, b"list v4")),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &older),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert_holds(&profile.database, &alice, (5, b"doc v5"), (5, b"list v5"));
}

#[test]
fn another_record_at_an_equal_version_is_refused() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = contact(&pin, (5, b"doc v5"), (5, b"list v5"));
    replace(&profile.database, &alice, None, &held).unwrap();

    for other in [
        contact(&pin, (5, b"another doc v5"), (5, b"list v5")),
        contact(&pin, (5, b"doc v5"), (5, b"another list v5")),
        contact(&pin, (6, b"doc v6"), (5, b"another list v5")),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &other),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert_holds(&profile.database, &alice, (5, b"doc v5"), (5, b"list v5"));
}

#[test]
fn a_contact_pinned_to_another_key_is_refused() {
    let profile = Profile::new();
    let ((alice, alice_pin), (_, bob_pin)) = (account_of(ALICE_SEED), account_of(BOB_SEED));
    let held = contact(&alice_pin, (1, b"doc"), (1, b"list"));
    replace(&profile.database, &alice, None, &held).unwrap();

    assert_eq!(
        replace(
            &profile.database,
            &alice,
            Some(&held),
            &contact_of(&alice, &bob_pin, (2, b"doc v2"), (2, b"list v2")),
        ),
        Err(StoreError::Contact(ContactError::ContactPinChanged))
    );

    assert_eq!(
        stored(&profile.database, &alice).identity_pq().as_bytes(),
        alice_pin.as_bytes()
    );
}

#[test]
fn a_record_with_the_state_of_another_account_is_not_written() {
    let profile = Profile::new();
    let ((alice, alice_pin), (bob, _)) = (account_of(ALICE_SEED), account_of(BOB_SEED));
    let malformed = StoreError::Contact(ContactError::ContactMalformed);

    // A record of Bob's account offered under Alice's row, first write and replacement.
    let bobs = contact_of(&bob, &alice_pin, (1, b"doc"), (1, b"list"));
    assert_eq!(
        replace(&profile.database, &alice, None, &bobs),
        Err(malformed)
    );
    assert!(load(&profile.database, &alice).unwrap().is_none());
    let held = contact(&alice_pin, (1, b"doc"), (1, b"list"));
    replace(&profile.database, &alice, None, &held).unwrap();
    let newer = contact_of(&bob, &alice_pin, (2, b"doc v2"), (2, b"list v2"));
    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &newer),
        Err(malformed)
    );
    assert_holds(&profile.database, &alice, (1, b"doc"), (1, b"list"));

    // A state of Bob's account cannot be put on Alice's record either.
    let state = Holding::default().state(&bob).unwrap();
    assert_eq!(held.with_reload_state(state).err(), Some(malformed));
}

#[test]
fn a_stale_read_cannot_overwrite_a_newer_write_of_another_handle() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();
    // Both handles read version 1; the other one writes version 3 first.
    let other = profile.second_handle();
    replace(
        &other,
        &alice,
        Some(&first),
        &contact(&pin, (3, b"doc v3"), (3, b"list v3")),
    )
    .unwrap();

    // The first handle still holds version 1 and offers version 2, which is
    // newer than what it read but older than what is stored.
    let outcome = replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_holds(&profile.database, &alice, (3, b"doc v3"), (3, b"list v3"));
}

#[test]
fn of_two_writers_that_read_the_same_contact_only_the_first_wins() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let first = contact(&pin, (1, b"doc v1"), (1, b"list v1"));
    replace(&profile.database, &alice, None, &first).unwrap();
    let other = profile.second_handle();

    replace(
        &profile.database,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    )
    .unwrap();
    let late = replace(
        &other,
        &alice,
        Some(&first),
        &contact(&pin, (2, b"another doc v2"), (2, b"list v2")),
    );

    assert_eq!(late, Err(StoreError::Contact(ContactError::ContactChanged)));
    assert_holds(&profile.database, &alice, (2, b"doc v2"), (2, b"list v2"));
}

#[test]
fn a_first_write_does_not_replace_a_contact_that_appeared_meanwhile() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let other = profile.second_handle();
    replace(
        &other,
        &alice,
        None,
        &contact(&pin, (4, b"doc v4"), (4, b"list v4")),
    )
    .unwrap();

    let outcome = replace(
        &profile.database,
        &alice,
        None,
        &contact(&pin, (1, b"doc v1"), (1, b"list v1")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert_holds(&profile.database, &alice, (4, b"doc v4"), (4, b"list v4"));
}

#[test]
fn a_write_that_expects_a_contact_does_not_create_one() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let phantom = contact(&pin, (1, b"doc"), (1, b"list"));

    let outcome = replace(
        &profile.database,
        &alice,
        Some(&phantom),
        &contact(&pin, (2, b"doc v2"), (2, b"list v2")),
    );

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(load(&profile.database, &alice).unwrap().is_none());
}
