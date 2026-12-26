// SPDX-License-Identifier: AGPL-3.0-only
//! The key checks of the reads of a contact (ADR 0028 section 2.10): a read that returns no device
//! key checks none, whatever number of keys the record holds, and a read that returns them checks
//! each one. Counted by the canonical key checks, always against the same call on a small record:
//! the identity key of the document is the one check an account lookup makes.

use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::work_count;
use pigeon_store::contact_device_notices::{
    self, acknowledge_added, acknowledge_removed, check_notices_layout, device_changes,
    plant_row_for_a_test,
};
use pigeon_store::contacts::{
    ContactIdentity, ContactRowNames, MAX_REVOKED_KEYS, RevokedKey, contact_row, delete_in,
    held_account_of_claim, identity_of_claim_in, load, replace, revoked_keys_held_in,
    stored_account_ids,
};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};

use super::stored_account_ids::{identity_doc, store, store_under_another_name};
use super::support::{
    ALICE_SEED, BOB_SEED, Edit, Profile, account_of, damage_key, edited, record_name, revoked,
    revoked_key, stored, with_revoked,
};
use crate::shared::plant_contact_row;

const MALFORMED: StoreError = StoreError::Contact(ContactError::ContactMalformed);
const NOTICES_MALFORMED: StoreError =
    StoreError::Contact(ContactError::ContactDeviceNoticesMalformed);

/// Alice's contact, a real identity document, holding `keys` as revoked.
fn hold(database: &Database, keys: &[RevokedKey]) -> AccountId {
    let alice = store(database, ALICE_SEED, identity_doc(ALICE_SEED));
    let held = stored(database, &alice);
    replace(
        database,
        &alice,
        Some(&held),
        &with_revoked(held.clone(), keys),
    )
    .unwrap();
    alice
}

/// Holds Alice's contact with `keys` revoked, one notice for each of them and a count of three
/// added devices.
fn hold_with_notices(database: &Database, keys: &[RevokedKey]) -> AccountId {
    let alice = hold(database, keys);
    let record = stored(database, &alice);
    database
        .transaction(|transaction| {
            contact_device_notices::raise_in(transaction, &alice, &record, keys, 3, 1)
        })
        .unwrap();
    alice
}

/// The canonical key checks `work` made, and what it returned.
fn key_checks<T>(work: impl FnOnce() -> T) -> (T, u32) {
    work_count::reset();
    let done = work();
    (done, work_count::take().canonical_key_checks)
}

/// The key checks of `read` on a contact with every revoked key and on one with none.
fn on_a_full_and_a_small_contact<T>(read: impl Fn(&Database, &AccountId) -> T) -> [(T, u32); 2] {
    [MAX_REVOKED_KEYS, 0].map(|count| {
        let profile = Profile::new();
        let alice = hold(&profile.database, &revoked(count));
        key_checks(|| read(&profile.database, &alice))
    })
}

#[test]
fn an_account_lookup_of_a_full_contact_checks_the_identity_key_only() {
    let [full, small] = on_a_full_and_a_small_contact(|database, alice| {
        held_account_of_claim(database, alice.as_bytes()).unwrap()
    });
    assert_eq!(full.1, small.1, "the lookup of a claim");
    assert_eq!(full.1, 1, "the identity key of the document");
    assert_eq!(full.0, small.0);
    assert!(full.0.is_some());

    let [full, small] =
        on_a_full_and_a_small_contact(|database, _| stored_account_ids(database).unwrap());
    assert_eq!(full.1, small.1, "the listing");
    assert_eq!(full.0, small.0);
    assert!(full.0[0].is_ok());

    // Control: the read that returns the keys checks each one.
    let [full, small] = on_a_full_and_a_small_contact(|database, alice| {
        load(database, alice).unwrap().unwrap().revoked_keys().len()
    });
    assert_eq!(full.0, MAX_REVOKED_KEYS);
    assert_eq!(full.1 - small.1, u32::try_from(MAX_REVOKED_KEYS).unwrap());
}

#[test]
fn the_row_and_the_identity_of_a_full_contact_check_no_device_key() {
    let [full, small] = on_a_full_and_a_small_contact(|database, alice| {
        let row = contact_row(database, alice).unwrap().unwrap();
        row.username().is_none()
    });
    assert_eq!((full, small), ((true, 1), (true, 1)), "the identity key");

    let [full, small] =
        on_a_full_and_a_small_contact(|database, alice| identity_of(database, alice).is_some());
    assert_eq!((full, small), ((true, 1), (true, 1)));
}

fn identity_of(database: &Database, account: &AccountId) -> Option<ContactIdentity> {
    database
        .transaction(|transaction| identity_of_claim_in(transaction, account.as_bytes()))
        .unwrap()
}

#[test]
fn the_identity_of_a_contact_is_the_one_its_record_holds() {
    let profile = Profile::new();
    let alice = hold(&profile.database, &revoked(1));

    let identity = identity_of(&profile.database, &alice).unwrap();

    let record = stored(&profile.database, &alice);
    assert_eq!(identity.account_id(), &alice);
    assert_eq!(identity.identity_pq(), record.identity_pq());
    assert_eq!(
        identity.identity_doc().bytes(),
        record.identity_doc().bytes()
    );
    let (nobody, _) = account_of(BOB_SEED);
    assert!(identity_of(&profile.database, &nobody).is_none());
}

/// The account that the identity read of `account` names, or the refusal of the read.
fn identity_account(
    database: &Database,
    account: &AccountId,
) -> Result<Option<AccountId>, StoreError> {
    database
        .transaction(|transaction| identity_of_claim_in(transaction, account.as_bytes()))
        .map(|identity| identity.map(|identity| *identity.account_id()))
}

#[test]
fn the_identity_read_refuses_each_layout_fault() {
    let edits: [(&str, Edit); 5] = [
        ("an unknown format", |record| record[0] = 7),
        ("an earlier format", |record| record[0] = 5),
        ("a truncated record", |record| {
            record.pop();
        }),
        ("a trailing byte", |record| record.push(0)),
        ("an empty record", Vec::clear),
    ];
    for (what, edit) in edits {
        let profile = Profile::new();
        let alice = hold(&profile.database, &revoked(1));
        assert_eq!(identity_account(&profile.database, &alice), Ok(Some(alice)));

        edited(&profile, &alice, edit);

        assert_eq!(
            identity_account(&profile.database, &alice),
            Err(MALFORMED),
            "{what}"
        );
    }
}

#[test]
fn it_refuses_a_doc_that_is_not_the_pin_or_names_another_account() {
    let another_pin = Profile::new();
    let alice = hold(&another_pin.database, &[]);
    let pin = stored(&another_pin.database, &alice)
        .identity_pq()
        .as_bytes()
        .to_vec();
    let name = record_name(&alice);
    let mut record = another_pin.database.get(&name).unwrap().unwrap().to_vec();
    let at = record
        .windows(pin.len())
        .position(|window| window == pin)
        .expect("the record holds the pin");
    record[at] ^= 1;
    plant_contact_row(&another_pin.database, &name, &record);
    assert_eq!(
        identity_account(&another_pin.database, &alice),
        Err(MALFORMED)
    );

    let another_account = Profile::new();
    let alice = store_under_another_name(&another_account.database, ALICE_SEED, BOB_SEED);
    let (bob, _) = account_of(BOB_SEED);
    assert_eq!(
        identity_account(&another_account.database, &alice),
        Err(MALFORMED)
    );
    assert_eq!(identity_account(&another_account.database, &bob), Ok(None));
}

/// The account a read of held revoked keys names and the bytes of the keys it returns.
type RevokedHeld = Result<Option<(AccountId, Vec<[u8; 33]>)>, StoreError>;

/// The revoked keys of the contact of `account` among `held`.
fn revoked_held(profile: &Profile, account: &AccountId, held: &[RevokedKey]) -> RevokedHeld {
    let hashes: BTreeSet<_> = held
        .iter()
        .map(|(_, key)| key.device_address_hash())
        .collect();
    let name = record_name(account);
    let account_hex = name.strip_prefix("contact.v1.").unwrap();
    revoked_keys_held_in(&profile.database, account_hex, &hashes).map(|found| {
        found.map(|(account, keys)| {
            let keys = keys.iter().map(DeviceAuthPublicKey::serialize).collect();
            (account, keys)
        })
    })
}

#[test]
fn the_revoked_keys_that_hold_a_session_are_returned_and_only_they_are_checked() {
    let profile = Profile::new();
    let keys = revoked(MAX_REVOKED_KEYS);
    let alice = hold(&profile.database, &keys);
    let stranger = revoked_key(9);
    let found = Ok(Some((alice, vec![keys[7].1.serialize()])));

    let (read, checks) = key_checks(|| revoked_held(&profile, &alice, &[keys[7], stranger]));
    assert_eq!(read, found);
    assert_eq!(checks, 2, "the found key and the identity key");

    let (read, checks) = key_checks(|| revoked_held(&profile, &alice, &[stranger]));
    assert_eq!((read, checks), (Ok(None), 0), "no revoked key is held");
    let (nobody, _) = account_of(BOB_SEED);
    assert_eq!(revoked_held(&profile, &nobody, &[keys[7]]), Ok(None));

    damage_key(&profile, &alice, &keys[8]);
    assert_eq!(
        revoked_held(&profile, &alice, &[keys[7], keys[8]]),
        found,
        "a bad key hides no other key"
    );
}

#[test]
fn load_still_refuses_a_bad_key() {
    let profile = Profile::new();
    let keys = revoked(3);
    let alice = hold(&profile.database, &keys);
    assert_eq!(stored(&profile.database, &alice).revoked_keys(), keys);

    damage_key(&profile, &alice, &keys[1]);

    assert_eq!(load(&profile.database, &alice).err(), Some(MALFORMED));
    // The one fault the layout does not see: the row still names its account.
    assert_eq!(
        held_account_of_claim(&profile.database, alice.as_bytes()),
        Ok(Some(alice))
    );
    assert_eq!(stored_account_ids(&profile.database), Ok(vec![Ok(alice)]));
}

#[test]
fn a_key_of_another_type_is_refused_by_every_lookup() {
    let profile = Profile::new();
    let keys = revoked(1);
    let alice = hold(&profile.database, &keys);
    let bytes = keys[0].1.serialize();
    edited(&profile, &alice, |record| {
        let at = record
            .windows(bytes.len())
            .position(|window| window == bytes)
            .unwrap();
        record[at] = 0x06;
    });

    assert_eq!(
        held_account_of_claim(&profile.database, alice.as_bytes()),
        Err(MALFORMED)
    );
    assert_eq!(
        contact_row(&profile.database, &alice).err(),
        Some(MALFORMED)
    );
}

#[test]
fn the_identity_and_the_row_of_a_contact_beside_a_tombstone_are_refused() {
    let profile = Profile::new();
    let alice = hold(&profile.database, &revoked(1));
    let name = record_name(&alice);
    let row = profile.database.get(&name).unwrap().unwrap().to_vec();
    profile
        .database
        .transaction(|transaction| delete_in(transaction, &alice))
        .unwrap();
    let identity = || identity_account(&profile.database, &alice);
    assert_eq!(identity(), Ok(None), "a deleted contact is none");
    assert!(contact_row(&profile.database, &alice).unwrap().is_none());

    plant_contact_row(&profile.database, &name, &row);

    let beside = StoreError::Contact(ContactError::ContactTombstoneMalformed);
    assert_eq!(identity(), Err(beside));
    let names = ContactRowNames::stored(&profile.database).unwrap();
    assert_eq!(
        names.refuse_beside_tombstone(&profile.database, &alice),
        Err(beside)
    );
    assert_eq!(load(&profile.database, &alice).err(), Some(beside));
}

#[test]
fn the_open_check_of_full_contact_notices_checks_no_key() {
    let profile = Profile::new();
    assert_eq!(check_notices_layout(&profile.database), Ok(()), "no record");
    hold_with_notices(&profile.database, &revoked(MAX_REVOKED_KEYS));

    let (checked, checks) = key_checks(|| check_notices_layout(&profile.database));

    assert_eq!(checked, Ok(()));
    assert_eq!(checks, 0);
}

#[test]
fn the_lines_of_a_full_contact_check_no_key_and_their_acknowledgements_check_each() {
    let profile = Profile::new();
    let alice = hold_with_notices(&profile.database, &revoked(MAX_REVOKED_KEYS));
    // Another contact in the store: no read of Alice's line meets it.
    store(&profile.database, BOB_SEED, identity_doc(BOB_SEED));
    let every_key = u32::try_from(MAX_REVOKED_KEYS).unwrap();

    let (lines, checks) = key_checks(|| device_changes(&profile.database, &alice));

    let lines = lines.unwrap();
    let (removed, added) = (lines.removed.unwrap(), lines.added.unwrap());
    assert_eq!((removed.count(), added.count()), (every_key, 3));
    assert_eq!(checks, 0);
    // Control: an acknowledgement rewrites the record, so it reads each key it holds.
    let (taken, checks) = key_checks(|| acknowledge_added(&profile.database, added));
    assert_eq!((taken, checks), (Ok(()), every_key));
    let (taken, checks) = key_checks(|| acknowledge_removed(&profile.database, removed));
    assert_eq!((taken, checks), (Ok(()), every_key));
}

/// The name of the notices record of `account`.
fn notices_name(account: &AccountId) -> String {
    record_name(account).replacen("contact.v1.", "contact.device_notices.v1.", 1)
}

#[test]
fn a_notices_record_of_no_contact_is_refused() {
    let profile = Profile::new();
    let alice = hold_with_notices(&profile.database, &revoked(2));
    let name = notices_name(&alice);
    let record = profile.database.get(&name).unwrap().unwrap().to_vec();
    assert_eq!(check_notices_layout(&profile.database), Ok(()), "control");

    let (bob, _) = account_of(BOB_SEED);
    plant_row_for_a_test(&profile.database, &bob, &record).unwrap();

    assert_eq!(
        check_notices_layout(&profile.database),
        Err(NOTICES_MALFORMED)
    );
    // The contact of Bob makes it the record of a contact, whatever that row holds.
    plant_contact_row(&profile.database, &record_name(&bob), b"not a contact");
    assert_eq!(check_notices_layout(&profile.database), Ok(()));
}

#[test]
fn a_notices_record_of_another_layout_is_refused_also_beside_a_malformed_contact() {
    let profile = Profile::new();
    let keys = revoked(2);
    let alice = hold_with_notices(&profile.database, &keys);
    let name = notices_name(&alice);
    let record = profile.database.get(&name).unwrap().unwrap().to_vec();
    let key_at = record
        .windows(33)
        .position(|window| window == keys[0].1.serialize())
        .unwrap();
    let mut other_type = record.clone();
    other_type[key_at] = 0x06;
    let mut longer = record.clone();
    longer.push(0);
    let mut bad_key = record;
    bad_key[key_at + 32] |= 0x80;
    // The one fault the layout does not see is refused by the call that reads the keys, which
    // writes nothing.
    plant_row_for_a_test(&profile.database, &alice, &bad_key).unwrap();
    assert_eq!(check_notices_layout(&profile.database), Ok(()));
    let lines = device_changes(&profile.database, &alice).unwrap();
    let removed = lines.removed.unwrap();
    assert_eq!(removed.count(), 2);
    assert_eq!(
        acknowledge_removed(&profile.database, removed),
        Err(NOTICES_MALFORMED)
    );
    assert_eq!(
        acknowledge_added(&profile.database, lines.added.unwrap()),
        Err(NOTICES_MALFORMED)
    );
    assert_eq!(
        profile.database.get(&name).unwrap().unwrap().to_vec(),
        bad_key
    );
    plant_contact_row(&profile.database, &record_name(&alice), b"not a contact");

    for (what, bytes) in [("another key type", other_type), ("a byte over", longer)] {
        plant_row_for_a_test(&profile.database, &alice, &bytes).unwrap();
        assert_eq!(
            check_notices_layout(&profile.database),
            Err(NOTICES_MALFORMED),
            "{what}"
        );
        assert_eq!(
            device_changes(&profile.database, &alice),
            Err(NOTICES_MALFORMED),
            "{what}: an error, never no line"
        );
    }
}
