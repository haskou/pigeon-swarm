// SPDX-License-Identifier: AGPL-3.0-only
//! `held_account_of_claim`: the account of the one contact stored under the name
//! a card's claim gives, derived from that row the way the listing derives it,
//! or `None` when no row has that name; a row that does not give its own
//! account is malformed, never `None` and never another account. Real seeds of
//! the shared mothers, real signed identity documents.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::identity_doc::account_of_doc;
use pigeon_crypto::mothers;
use pigeon_crypto::work_count;
use pigeon_store::contacts::{held_account_of_claim, replace};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};

use super::stored_account_ids::{
    edited_doc, hold_two_sharing_a_classical_key, identity_doc, store, store_under_another_name,
};
use super::support::{Profile, account_of, contact, record_name};
use crate::shared::plant_contact_row;

/// Holds the account of `seed` as a contact, from its own document.
fn hold(database: &Database, seed: &[u8]) -> AccountId {
    store(database, seed, identity_doc(seed))
}

fn lookup(database: &Database, claim: &AccountId) -> Result<Option<AccountId>, StoreError> {
    held_account_of_claim(database, claim.as_bytes())
}

#[test]
fn the_claim_of_each_held_contact_finds_that_contact_only() {
    let profile = Profile::new();
    let seeds: [&[u8]; 3] = [
        mothers::provisioning_a(),
        mothers::provisioning_b(),
        mothers::provisioning_c(),
    ];
    let held = seeds.map(|seed| hold(&profile.database, seed));
    let keys = [
        mothers::account_keys_a(),
        mothers::account_keys_b(),
        mothers::account_keys_c(),
    ]
    .map(Result::unwrap);
    let first_in_name_order = held.iter().min_by_key(|id| record_name(id)).unwrap();
    assert!(
        held.iter().any(|id| id != first_in_name_order),
        "a claim that is not the first row is looked up"
    );

    for (keys, id) in keys.iter().zip(&held) {
        let found = lookup(&profile.database, id).unwrap().unwrap();

        assert_eq!(found.as_bytes(), id.as_bytes());
        assert_eq!(found, *keys.account_id());
    }
}

#[test]
fn a_claim_the_profile_holds_no_contact_of_is_none() {
    let profile = Profile::new();
    hold(&profile.database, mothers::provisioning_a());
    hold(&profile.database, mothers::provisioning_b());
    let (stranger, _) = account_of(mothers::provisioning_c());

    assert_eq!(lookup(&profile.database, &stranger), Ok(None));
    for claim in [[0x00; 32], [0xFF; 32]] {
        assert_eq!(held_account_of_claim(&profile.database, &claim), Ok(None));
    }
}

#[test]
fn a_claim_whose_row_holds_another_accounts_doc_is_malformed_never_that_account() {
    let profile = Profile::new();
    let alice = store_under_another_name(
        &profile.database,
        mothers::provisioning_a(),
        mothers::provisioning_b(),
    );
    let (bob, _) = account_of(mothers::provisioning_b());

    assert_eq!(
        lookup(&profile.database, &alice),
        Err(StoreError::Contact(ContactError::ContactMalformed))
    );
    assert_eq!(lookup(&profile.database, &bob), Ok(None));
}

#[test]
fn a_malformed_row_of_the_claim_is_contact_malformed_not_none() {
    let seed = mothers::provisioning_a();
    let (alice, pin) = account_of(seed);
    let unreadable = Profile::new();
    plant_contact_row(
        &unreadable.database,
        &record_name(&alice),
        b"not a contact record",
    );
    let undecodable_doc = Profile::new();
    replace(
        &undecodable_doc.database,
        &alice,
        None,
        &contact(&pin, (1, b"doc"), (1, b"list")),
    )
    .unwrap();
    let non_canonical_key = Profile::new();
    let doc = edited_doc(seed, |signed| {
        signed.fields.identity_public_key[0] = 0x06;
    });
    store(&non_canonical_key.database, seed, doc);

    for profile in [unreadable, undecodable_doc, non_canonical_key] {
        assert_eq!(
            lookup(&profile.database, &alice),
            Err(StoreError::Contact(ContactError::ContactMalformed))
        );
    }
}

#[test]
fn a_malformed_row_of_another_contact_does_not_fail_the_claim() {
    let profile = Profile::new();
    let alice = hold(&profile.database, mothers::provisioning_a());
    let (bob, _) = account_of(mothers::provisioning_b());
    plant_contact_row(
        &profile.database,
        &record_name(&bob),
        b"not a contact record",
    );

    assert_eq!(lookup(&profile.database, &alice), Ok(Some(alice)));
}

#[test]
fn the_lookup_checks_no_signature_and_hashes_one_account_whatever_the_count() {
    let profile = Profile::new();
    let held = [
        mothers::provisioning_a(),
        mothers::provisioning_b(),
        mothers::provisioning_c(),
    ]
    .map(|seed| hold(&profile.database, seed));
    let doc = identity_doc(mothers::provisioning_c());
    work_count::reset();
    let _ = account_of_doc(&doc).unwrap();
    let one_account = work_count::take().hashed_bytes;
    assert!(one_account > 0, "the derivation is counted");

    let found = lookup(&profile.database, &held[2]).unwrap();

    let work = work_count::take();
    assert_eq!(found, Some(held[2]));
    assert_eq!(work.classical_signature_checks, 0);
    assert_eq!(work.post_quantum_signature_checks, 0);
    assert_eq!(work.hashed_bytes, one_account);
}

/// F6 mode (b): the claim of each of two accounts that share a classical key
/// finds its own row, never the other one.
#[test]
fn the_claims_of_two_contacts_sharing_a_classical_key_find_their_own_rows() {
    let profile = Profile::new();
    let (alice, twin) = hold_two_sharing_a_classical_key(
        &profile.database,
        mothers::provisioning_a(),
        mothers::provisioning_b(),
    );

    assert_ne!(alice, twin);
    assert_eq!(lookup(&profile.database, &alice), Ok(Some(alice)));
    assert_eq!(lookup(&profile.database, &twin), Ok(Some(twin)));
}
