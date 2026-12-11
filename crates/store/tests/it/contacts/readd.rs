// SPDX-License-Identifier: AGPL-3.0-only
//! The first write of the contact record of a deleted account (ADR 0011 section 2.6.7, "The
//! re-add of a deleted account"): it must go forward from the tombstone in the transaction that
//! writes it, by both write paths, and removes the tombstone with it. Nothing is merged into the
//! record: a record that does not hold what the tombstone holds is refused with nothing written.
//! Real `SQLCipher` files; the contact is deleted by `contacts::delete_in`.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_store::contacts::{
    ContactRecord, KeyAddedAt, RevokedKey, delete_in, load, load_tombstone, replace, replace_in,
};
use pigeon_store::error::{ContactError, StoreError};

use super::support::{ALICE_SEED, Profile, account_of, contact, record_name, revoked_key};

const NOT_NEWER: StoreError = StoreError::Contact(ContactError::ContactNotNewer);
const TOMBSTONE_MALFORMED: StoreError =
    StoreError::Contact(ContactError::ContactTombstoneMalformed);

/// A contact at the versions `doc` and `list` that holds `revoked` with their `added_at` and the
/// checkpoint `floor` and `count`.
fn held(
    pin: &IdentityPqPublicKey,
    doc: u64,
    list: u64,
    revoked: &[(RevokedKey, u64)],
    (floor, count): (u64, u32),
) -> ContactRecord {
    let keys: Vec<RevokedKey> = revoked.iter().map(|(key, _)| *key).collect();
    let added_at: Vec<KeyAddedAt> = revoked.iter().map(|((_, key), at)| (*key, *at)).collect();
    contact(pin, (doc, b"doc"), (list, b"list"))
        .with_revoked_keys(keys)
        .unwrap()
        .with_checkpoint(floor, count, added_at)
        .unwrap()
}

fn delete(profile: &Profile, account: &AccountId) {
    profile
        .database
        .transaction(|transaction| delete_in(transaction, account))
        .unwrap();
}

/// A profile whose only contact, `record`, is deleted: the account, its pin, the profile and the
/// stored bytes of the contact before the delete.
fn deleted(record: impl FnOnce(&IdentityPqPublicKey) -> ContactRecord) -> Deleted {
    let profile = Profile::new();
    let (account, pin) = account_of(ALICE_SEED);
    replace(&profile.database, &account, None, &record(&pin)).unwrap();
    let contact_before = profile
        .database
        .get(&record_name(&account))
        .unwrap()
        .unwrap()
        .to_vec();
    delete(&profile, &account);
    Deleted {
        profile,
        account,
        pin,
        contact_before,
    }
}

struct Deleted {
    profile: Profile,
    account: AccountId,
    pin: IdentityPqPublicKey,
    contact_before: Vec<u8>,
}

impl Deleted {
    /// Writes `again` as the first record of the account again, by `replace`.
    fn re_add(&self, again: &ContactRecord) -> Result<(), StoreError> {
        replace(&self.profile.database, &self.account, None, again)
    }

    /// Asserts that `again` is refused with `refusal`, the tombstone is as it was and no contact
    /// record exists.
    fn assert_refused(&self, again: &ContactRecord, refusal: &StoreError) {
        let tombstone_before = self.tombstone_bytes();
        assert_eq!(self.re_add(again).as_ref(), Err(refusal));
        assert_eq!(self.tombstone_bytes(), tombstone_before);
        assert!(self.contact_bytes().is_none());
    }

    /// Asserts that `again` is the contact of the account and its tombstone is gone.
    fn assert_accepted(&self, again: &ContactRecord) {
        self.re_add(again).unwrap();
        assert!(
            load(&self.profile.database, &self.account)
                .unwrap()
                .unwrap()
                == *again
        );
        assert!(self.tombstone_bytes().is_none());
    }

    /// The stored value of the tombstone, if the account has one.
    fn tombstone_bytes(&self) -> Option<Vec<u8>> {
        let name = format!(
            "contact.tombstone.v1.{}",
            hex::encode(self.account.as_bytes())
        );
        self.profile
            .database
            .get(&name)
            .unwrap()
            .map(|value| value.to_vec())
    }

    /// The stored value of the contact record, if the account has one.
    fn contact_bytes(&self) -> Option<Vec<u8>> {
        let name = record_name(&self.account);
        self.profile
            .database
            .get(&name)
            .unwrap()
            .map(|value| value.to_vec())
    }

    /// Puts the contact record of before the delete back beside the tombstone: the shape of a
    /// profile that a bug or a writer of the profile key damaged.
    fn plant_the_old_contact(&self) {
        let name = record_name(&self.account);
        self.profile
            .database
            .put(&name, &self.contact_before)
            .unwrap();
    }
}

#[test]
fn an_identity_doc_below_the_floor_of_the_tombstone_is_refused_and_nothing_is_written() {
    let gone = deleted(|pin| held(pin, 5, 9, &[], (0, 0)));

    gone.assert_refused(&held(&gone.pin, 4, 9, &[], (0, 0)), &NOT_NEWER);
}

#[test]
fn a_device_list_below_the_floor_of_the_tombstone_is_refused_and_nothing_is_written() {
    let gone = deleted(|pin| held(pin, 5, 9, &[], (0, 0)));

    gone.assert_refused(&held(&gone.pin, 5, 8, &[], (0, 0)), &NOT_NEWER);
}

#[test]
fn records_at_the_versions_of_the_tombstone_are_accepted_and_remove_it() {
    let gone = deleted(|pin| held(pin, 5, 9, &[], (0, 0)));

    gone.assert_accepted(&held(&gone.pin, 5, 9, &[], (0, 0)));
}

#[test]
fn records_above_the_versions_of_the_tombstone_are_accepted() {
    let gone = deleted(|pin| held(pin, 5, 9, &[], (0, 0)));

    gone.assert_accepted(&held(&gone.pin, 6, 10, &[], (0, 0)));
}

#[test]
fn a_checkpoint_floor_below_the_floor_of_the_tombstone_is_refused() {
    let gone = deleted(|pin| held(pin, 1, 20, &[], (10, 2)));

    gone.assert_refused(&held(&gone.pin, 1, 20, &[], (9, 2)), &NOT_NEWER);
}

#[test]
fn a_compacted_count_below_the_count_of_the_tombstone_is_refused() {
    let gone = deleted(|pin| held(pin, 1, 20, &[], (10, 2)));

    gone.assert_refused(&held(&gone.pin, 1, 20, &[], (10, 1)), &NOT_NEWER);
}

#[test]
fn the_floor_and_the_count_of_the_tombstone_or_above_are_accepted() {
    let gone = deleted(|pin| held(pin, 1, 20, &[], (10, 2)));

    gone.assert_accepted(&held(&gone.pin, 1, 20, &[], (12, 3)));
}

#[test]
fn a_record_that_drops_a_revoked_key_its_floor_does_not_cover_is_refused_and_nothing_is_written() {
    let key = revoked_key(4);
    let gone = deleted(|pin| held(pin, 1, 9, &[(key, 5)], (0, 0)));

    gone.assert_refused(&held(&gone.pin, 1, 9, &[], (0, 0)), &NOT_NEWER);
    // The positive twin: the same record that holds the key is accepted.
    gone.assert_accepted(&held(&gone.pin, 1, 9, &[(key, 5)], (0, 0)));
}

#[test]
fn a_record_that_holds_other_keys_but_not_the_revoked_one_is_refused() {
    let key = revoked_key(4);
    let gone = deleted(|pin| held(pin, 1, 9, &[(key, 5)], (0, 0)));

    gone.assert_refused(
        &held(&gone.pin, 1, 9, &[(revoked_key(6), 5)], (0, 0)),
        &NOT_NEWER,
    );
}

#[test]
fn a_revoked_key_may_be_absent_when_the_floor_of_the_record_revokes_it() {
    let key = revoked_key(4);
    let gone = deleted(|pin| held(pin, 1, 9, &[(key, 5)], (0, 0)));

    // The floor 6 is above the `added_at` 5 of the key: the key leaves with the floor.
    gone.assert_accepted(&held(&gone.pin, 1, 9, &[], (6, 1)));
}

#[test]
fn a_revoked_key_is_not_covered_by_a_floor_equal_to_its_added_at() {
    let key = revoked_key(4);
    let gone = deleted(|pin| held(pin, 1, 9, &[(key, 5)], (0, 0)));

    gone.assert_refused(&held(&gone.pin, 1, 9, &[], (5, 1)), &NOT_NEWER);
}

#[test]
fn a_record_written_in_a_transaction_that_fails_leaves_the_tombstone_and_no_contact() {
    let gone = deleted(|pin| held(pin, 1, 9, &[], (0, 0)));
    let tombstone_before = gone.tombstone_bytes();

    let outcome = gone.profile.database.transaction(|transaction| {
        replace_in(
            transaction,
            &gone.account,
            None,
            &held(&gone.pin, 2, 9, &[], (0, 0)),
        )?;
        Err::<(), _>(StoreError::StorageMissingOrPresent)
    });

    assert_eq!(outcome, Err(StoreError::StorageMissingOrPresent));
    assert_eq!(gone.tombstone_bytes(), tombstone_before);
    assert!(gone.contact_bytes().is_none());
}

#[test]
fn the_write_in_a_transaction_obeys_the_same_rule_and_removes_the_tombstone_with_the_record() {
    let gone = deleted(|pin| held(pin, 5, 9, &[], (0, 0)));
    let database = &gone.profile.database;

    let refused = database.transaction(|transaction| {
        replace_in(
            transaction,
            &gone.account,
            None,
            &held(&gone.pin, 4, 9, &[], (0, 0)),
        )
    });
    let accepted = database.transaction(|transaction| {
        replace_in(
            transaction,
            &gone.account,
            None,
            &held(&gone.pin, 5, 9, &[], (0, 0)),
        )
    });

    assert_eq!(refused, Err(NOT_NEWER));
    assert_eq!(accepted, Ok(true));
    assert!(load(database, &gone.account).unwrap().is_some());
    assert!(load_tombstone(database, &gone.account).unwrap().is_none());
}

#[test]
fn a_contact_held_beside_a_tombstone_is_refused_by_load_and_by_the_first_write() {
    let gone = deleted(|pin| held(pin, 2, 6, &[], (0, 0)));
    gone.plant_the_old_contact();
    let database = &gone.profile.database;
    let tombstone = gone.tombstone_bytes();

    assert_eq!(
        load(database, &gone.account).err(),
        Some(TOMBSTONE_MALFORMED)
    );
    assert_eq!(
        gone.re_add(&held(&gone.pin, 3, 7, &[], (0, 0))).err(),
        Some(TOMBSTONE_MALFORMED)
    );
    assert_eq!(gone.tombstone_bytes(), tombstone);
    assert_eq!(
        gone.contact_bytes().as_deref(),
        Some(gone.contact_before.as_slice())
    );
}

#[test]
fn a_contact_held_beside_a_tombstone_is_refused_by_the_delete() {
    let gone = deleted(|pin| held(pin, 2, 6, &[], (0, 0)));
    gone.plant_the_old_contact();
    let tombstone = gone.tombstone_bytes();

    let outcome = gone
        .profile
        .database
        .transaction(|transaction| delete_in(transaction, &gone.account));

    assert_eq!(outcome, Err(TOMBSTONE_MALFORMED));
    assert_eq!(gone.tombstone_bytes(), tombstone);
    assert_eq!(
        gone.contact_bytes().as_deref(),
        Some(gone.contact_before.as_slice())
    );
}

#[test]
fn a_contact_deleted_again_keeps_floors_at_or_above_the_first_and_every_revoked_key() {
    let (first, second) = (revoked_key(4), revoked_key(5));
    let gone = deleted(|pin| held(pin, 2, 6, &[(first, 3)], (0, 0)));
    // The re-add holds the first key, a second revocation and a higher floor that revokes neither.
    gone.assert_accepted(&held(&gone.pin, 3, 8, &[(first, 3), (second, 7)], (2, 1)));

    delete(&gone.profile, &gone.account);

    let tombstone = load_tombstone(&gone.profile.database, &gone.account)
        .unwrap()
        .unwrap();
    assert_eq!(tombstone.identity_doc_version(), 3);
    assert_eq!(tombstone.device_list_version(), 8);
    assert_eq!(tombstone.floor(), 2);
    assert_eq!(tombstone.compacted_count(), 1);
    let mut kept: Vec<RevokedKey> = vec![first, second];
    kept.sort_by_key(|(_, key)| key.serialize());
    assert_eq!(tombstone.revoked_keys(), kept.as_slice());
    assert_eq!(tombstone.added_at(&first.1), Some(3));
    assert_eq!(tombstone.added_at(&second.1), Some(7));
}
