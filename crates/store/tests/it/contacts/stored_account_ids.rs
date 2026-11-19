// SPDX-License-Identifier: AGPL-3.0-only
//! The accounts a profile holds contacts of (PS-920), for the start-up sweep of `PS-348`: real signed `IdentityDoc` bytes, because the id is derived from them.

use super::support::{ALICE_SEED, BOB_SEED, Profile, account_of, contact, record_name};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::identity_doc::account_of_doc;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::{mothers, work_count};
use pigeon_proto::identity_records::{IdentityDoc, RecordSignature, Signed};
use pigeon_store::contacts::{
    ContactRecord, SignedRecord, held_account_of_claim, replace, stored_account_ids,
};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};

pub(super) fn identity_doc(seed: &[u8]) -> Vec<u8> {
    let seed = Seed::from_provisioning(seed).unwrap();
    let identity = seed.identity().unwrap();
    let identity_pq = seed.identity_pq().unwrap();
    RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .identity_doc(1, Vec::new())
        .unwrap()
}

/// Stores under the account of `name_seed` a contact holding `doc`, pinned
/// to the ML-DSA-87 key of `name_seed`.
pub(super) fn store(database: &Database, name_seed: &[u8], doc: Vec<u8>) -> AccountId {
    let (account_id, pin) = account_of(name_seed);
    store_pinned(database, &account_id, pin, doc);
    account_id
}

/// Stores under the row of `account_id` a contact pinned to `pin` holding
/// `doc`.
pub(super) fn store_pinned(
    database: &Database,
    account_id: &AccountId,
    pin: IdentityPqPublicKey,
    doc: Vec<u8>,
) {
    let record = ContactRecord::new(
        pin,
        SignedRecord::new(1, doc).unwrap(),
        SignedRecord::new(1, b"list".to_vec()).unwrap(),
    );
    replace(database, account_id, None, &record).unwrap();
}

/// Stores under the row of the account of `name_seed` the document of
/// `doc_seed`, pinned to the document's own ML-DSA-87 key, so only the row
/// name tells the record apart from the contact of `doc_seed`.
pub(super) fn store_under_another_name(
    database: &Database,
    name_seed: &[u8],
    doc_seed: &[u8],
) -> AccountId {
    let (account_id, _) = account_of(name_seed);
    let (_, doc_pin) = account_of(doc_seed);
    store_pinned(database, &account_id, doc_pin, identity_doc(doc_seed));
    account_id
}

/// Holds, beside the contact of `classical_seed`, the account that shares
/// its classical key with the ML-DSA-87 key of `pq_seed` (the
/// self-consistent mode (b) document of the test-only signer), each pinned
/// to its own ML-DSA-87 key. Returns the two accounts, the seed's first.
pub(super) fn hold_two_sharing_a_classical_key(
    database: &Database,
    classical_seed: &[u8],
    pq_seed: &[u8],
) -> (AccountId, AccountId) {
    let own = store(database, classical_seed, identity_doc(classical_seed));
    let identity = Seed::from_provisioning(classical_seed)
        .unwrap()
        .identity()
        .unwrap();
    let foreign_pq = Seed::from_provisioning(pq_seed)
        .unwrap()
        .identity_pq()
        .unwrap();
    let twin_doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &identity,
        &foreign_pq,
        1,
        Vec::new(),
    )
    .unwrap();
    let twin = account_of_doc(&twin_doc).unwrap();
    let (_, foreign_pin) = account_of(pq_seed);
    store_pinned(database, &twin, foreign_pin, twin_doc);
    (own, twin)
}

/// The real document of `seed` with `edit` applied, encoded again.
pub(super) fn edited_doc(seed: &[u8], edit: impl FnOnce(&mut Signed<IdentityDoc>)) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(&identity_doc(seed)).unwrap();
    edit(&mut signed);
    signed.encode().unwrap()
}

fn accounts_ok(listed: Vec<Result<AccountId, StoreError>>) -> Vec<AccountId> {
    listed.into_iter().map(Result::unwrap).collect()
}

/// Ascending by the row name, the order of the listing.
fn in_name_order(mut accounts: Vec<AccountId>) -> Vec<AccountId> {
    accounts.sort_by_key(record_name);
    accounts
}

#[test]
fn a_profile_with_no_contact_lists_no_account() {
    let profile = Profile::new();
    assert_eq!(stored_account_ids(&profile.database).unwrap(), Vec::new());
}

#[test]
fn the_account_of_each_stored_contact_is_listed_once() {
    let profile = Profile::new();
    let alice = store(&profile.database, ALICE_SEED, identity_doc(ALICE_SEED));
    let bob = store(&profile.database, BOB_SEED, identity_doc(BOB_SEED));

    let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

    assert_eq!(listed, in_name_order(vec![alice, bob]));
}

#[test]
fn names_outside_the_contacts_are_not_listed() {
    let profile = Profile::new();
    let alice = store(&profile.database, ALICE_SEED, identity_doc(ALICE_SEED));
    for name in ["contact.v2.00", "contact.v1", "contacts", "own.records.v1"] {
        profile.database.put(name, b"not a contact").unwrap();
    }

    let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

    assert_eq!(listed, vec![alice]);
}

/// The sweep of `PS-348` (case B12): one bad contact does not hide the others.
fn assert_one_malformed_and_bob_listed(database: &Database) {
    let bob = store(database, BOB_SEED, identity_doc(BOB_SEED));
    let listed = stored_account_ids(database).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(
        listed
            .iter()
            .filter(|entry| **entry == Err(StoreError::Contact(ContactError::ContactMalformed)))
            .count(),
        1
    );
    assert!(listed.contains(&Ok(bob)));
}

#[test]
fn a_record_the_store_cannot_read_is_malformed_and_the_others_are_listed() {
    let profile = Profile::new();
    let (alice, _) = account_of(ALICE_SEED);
    profile
        .database
        .put(&record_name(&alice), b"not a contact record")
        .unwrap();

    assert_one_malformed_and_bob_listed(&profile.database);
}

#[test]
fn an_identity_doc_that_does_not_decode_is_malformed_and_the_others_are_listed() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    replace(
        &profile.database,
        &alice,
        None,
        &contact(&pin, (1, b"doc"), (1, b"list")),
    )
    .unwrap();

    assert_one_malformed_and_bob_listed(&profile.database);
}

#[test]
fn an_identity_key_that_is_not_canonical_is_malformed_and_the_others_are_listed() {
    let profile = Profile::new();
    let doc = edited_doc(ALICE_SEED, |signed| {
        signed.fields.identity_public_key[0] = 0x06;
    });
    store(&profile.database, ALICE_SEED, doc);

    assert_one_malformed_and_bob_listed(&profile.database);
}

/// One value, one encoding: a document cannot speak for the row of another
/// account, so no sweep of that account starts from it. The pin is the
/// document's own key, so only the row name refuses it.
#[test]
fn a_document_stored_under_the_name_of_another_account_is_malformed() {
    let profile = Profile::new();
    store_under_another_name(&profile.database, ALICE_SEED, BOB_SEED);

    assert_eq!(
        stored_account_ids(&profile.database).unwrap(),
        vec![Err(StoreError::Contact(ContactError::ContactMalformed))]
    );
}

/// F6 mode (b): one classical key with two ML-DSA-87 keys is two accounts,
/// each the account of its own row's document and pin.
#[test]
fn two_contacts_sharing_a_classical_key_are_two_rows() {
    let profile = Profile::new();
    let (alice, twin) = hold_two_sharing_a_classical_key(
        &profile.database,
        mothers::provisioning_a(),
        mothers::provisioning_b(),
    );
    let classical_key_of = |account_id: &AccountId| {
        let held = super::support::stored(&profile.database, account_id);
        Signed::<IdentityDoc>::decode(held.identity_doc().bytes())
            .unwrap()
            .fields
            .identity_public_key
    };

    let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

    assert_ne!(alice, twin);
    assert_eq!(classical_key_of(&alice), classical_key_of(&twin));
    assert_eq!(listed, in_name_order(vec![alice, twin]));
}

/// A row named by the account of its own document but pinned to another
/// ML-DSA-87 key does not give that account: the account comes from the
/// keys the contact is pinned to, never from the document alone.
#[test]
fn a_contact_row_whose_doc_pq_key_is_not_its_pin_is_malformed() {
    let profile = Profile::new();
    let seed = mothers::provisioning_a();
    let doc = identity_doc(seed);
    let alice = account_of_doc(&doc).unwrap();
    let (_, other_pin) = account_of(mothers::provisioning_b());
    store_pinned(&profile.database, &alice, other_pin, doc);

    assert_eq!(
        stored_account_ids(&profile.database).unwrap(),
        vec![Err(StoreError::Contact(ContactError::ContactMalformed))]
    );
    assert_eq!(
        held_account_of_claim(&profile.database, alice.as_bytes()),
        Err(StoreError::Contact(ContactError::ContactMalformed))
    );
}

/// The listing runs at every open of a profile, so it costs no signature
/// (`PS-348`, case B11): a corrupted signature is not even looked at.
#[test]
fn the_listing_checks_no_signature() {
    let profile = Profile::new();
    let doc = edited_doc(ALICE_SEED, |signed| {
        let (mut classical, mut post_quantum) = (
            *signed.signature.classical(),
            Box::new(*signed.signature.post_quantum()),
        );
        classical[0] ^= 1;
        post_quantum[0] ^= 1;
        signed.signature = RecordSignature::new(classical, post_quantum);
    });
    let alice = store(&profile.database, ALICE_SEED, doc);
    work_count::reset();

    let listed = accounts_ok(stored_account_ids(&profile.database).unwrap());

    let work = work_count::take();
    assert_eq!(listed, vec![alice]);
    assert_eq!(work.classical_signature_checks, 0);
    assert_eq!(work.post_quantum_signature_checks, 0);
}

#[allow(
    clippy::type_complexity,
    reason = "the binding spells the full signature on purpose; an alias would hide it"
)]
#[test]
fn the_listing_takes_only_the_database() {
    let _: fn(&Database) -> Result<Vec<Result<AccountId, StoreError>>, StoreError> =
        stored_account_ids;
}
