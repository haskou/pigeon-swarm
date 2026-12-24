// SPDX-License-Identifier: AGPL-3.0-only
//! The username of a contact added by username (ADR 0030 section 1): it is stored as a canonical
//! name, read back through a restart, absent for a contact added any other way, and a stored name
//! that is not canonical or is over the cap makes the record malformed, never a changed name.
//! Real `SQLCipher` files.

use pigeon_crypto::handle::name::HandleName;
use pigeon_proto::handle_entry::MAX_HANDLE_NAME_BYTES;
use pigeon_store::contacts::{
    ContactRecord, PlantedRow, held_account_of_claim, load, plant_row_for_a_test, replace,
    stored_account_ids, username_of,
};
use pigeon_store::error::{ContactError, StoreError};

use super::stored_account_ids::{identity_doc, store_pinned};
use super::support::{ALICE_SEED, BOB_SEED, Profile, account_of, contact, contact_of, stored};

const MALFORMED: StoreError = StoreError::Contact(ContactError::ContactMalformed);

fn name(text: &str) -> HandleName {
    HandleName::normalize(text).unwrap()
}

/// Alice's contact, pinned to her key, labelled `username`.
fn named(username: Option<&str>) -> ContactRecord {
    let (_, pin) = account_of(ALICE_SEED);
    contact(&pin, (1, b"doc"), (1, b"list")).with_username(username.map(name))
}

#[test]
fn a_contact_added_by_username_keeps_it_through_a_restart() {
    let mut profile = Profile::new();
    let (alice, _) = account_of(ALICE_SEED);
    replace(&profile.database, &alice, None, &named(Some("alice.b_2"))).unwrap();

    profile.restart();

    let held = stored(&profile.database, &alice);
    assert_eq!(held.username().map(HandleName::as_str), Some("alice.b_2"));
    assert!(held == named(Some("alice.b_2")));
    assert_eq!(
        username_of(&profile.database, &alice),
        Ok(Some(name("alice.b_2")))
    );
}

#[test]
fn a_replacement_may_set_change_or_drop_the_username_but_never_the_pin() {
    let profile = Profile::new();
    let (alice, _) = account_of(ALICE_SEED);
    let (_, bobs_pin) = account_of(BOB_SEED);
    let by_card = named(None);
    replace(&profile.database, &alice, None, &by_card).unwrap();

    let first = named(Some("alice"));
    replace(&profile.database, &alice, Some(&by_card), &first).unwrap();
    let renamed = named(Some("alice.two"));
    replace(&profile.database, &alice, Some(&first), &renamed).unwrap();
    assert_eq!(
        stored(&profile.database, &alice)
            .username()
            .map(HandleName::as_str),
        Some("alice.two")
    );
    let dropped = named(None);
    replace(&profile.database, &alice, Some(&renamed), &dropped).unwrap();
    assert_eq!(stored(&profile.database, &alice).username(), None);

    // The name is a label: another pin is still refused, with or without a name.
    let repinned =
        contact_of(&alice, &bobs_pin, (1, b"doc"), (1, b"list")).with_username(Some(name("alice")));
    assert_eq!(
        replace(&profile.database, &alice, Some(&dropped), &repinned).err(),
        Some(StoreError::Contact(ContactError::ContactPinChanged))
    );
}

/// The row of `named(Some("alice"))` with `username` as the bytes of its name.
fn planted(profile: &Profile, username: &[u8]) {
    let (alice, _) = account_of(ALICE_SEED);
    let row = PlantedRow {
        username: username.to_vec(),
        ..PlantedRow::of(&named(None))
    };
    plant_row_for_a_test(&profile.database, &alice, &row).unwrap();
}

#[test]
fn a_stored_username_that_is_not_canonical_or_is_over_the_cap_is_malformed() {
    // The grammar of a name has its table in `pigeon-crypto`; the store only shows that a stored
    // name goes through it and that the cap is held.
    let too_long = "a".repeat(MAX_HANDLE_NAME_BYTES + 1);
    let cases: [(&str, &[u8]); 2] = [
        ("upper case, which is never folded here", b"Alice"),
        ("over the cap by one", too_long.as_bytes()),
    ];
    for (what, bytes) in cases {
        let profile = Profile::new();
        let (alice, _) = account_of(ALICE_SEED);
        planted(&profile, bytes);
        assert_eq!(
            load(&profile.database, &alice).err(),
            Some(MALFORMED),
            "{what}"
        );
    }
}

#[test]
fn a_row_with_a_bad_username_is_no_account_for_the_listing_and_the_claim_lookup() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    store_pinned(&profile.database, &alice, pin, identity_doc(ALICE_SEED));
    let (bob, bobs_pin) = account_of(BOB_SEED);
    store_pinned(&profile.database, &bob, bobs_pin, identity_doc(BOB_SEED));

    // Alice's row gets a name that is not canonical; Bob's row stays as written.
    let name_bytes = b"Alice";
    let row = PlantedRow {
        username: name_bytes.to_vec(),
        ..PlantedRow::of(&stored(&profile.database, &alice))
    };
    plant_row_for_a_test(&profile.database, &alice, &row).unwrap();

    let listed = stored_account_ids(&profile.database).unwrap();
    assert_eq!(listed.iter().filter(|entry| entry.is_ok()).count(), 1);
    assert_eq!(
        listed
            .iter()
            .filter(|entry| **entry == Err(MALFORMED))
            .count(),
        1
    );
    assert_eq!(
        held_account_of_claim(&profile.database, alice.as_bytes()),
        Err(MALFORMED)
    );
    assert_eq!(
        held_account_of_claim(&profile.database, bob.as_bytes()),
        Ok(Some(bob))
    );
}
