// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the contacts tests share: the real profile, the seeds and the contact builders.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_crypto::seed::Seed;
use pigeon_store::contacts::{ContactRecord, RevokedKey, SignedRecord, load};
use pigeon_store::database::Database;

pub(crate) const ALICE_SEED: &[u8] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
pub(crate) const BOB_SEED: &[u8] =
    b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

pub(crate) use crate::shared::{Holding, Profile};

/// The account of `seed` and the ML-DSA-87 key a contact of it is pinned to,
/// from the product signer over its two keys.
pub(crate) fn account_of(seed: &[u8]) -> (AccountId, IdentityPqPublicKey) {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let keys = signer.keys();
    (*keys.account_id(), keys.identity_pq_public_key().clone())
}

pub(crate) fn signed(version: u64, bytes: &[u8]) -> SignedRecord {
    SignedRecord::new(version, bytes.to_vec()).unwrap()
}

/// The contact of `account_id` pinned to `pin`.
pub(crate) fn contact_of(
    account_id: &AccountId,
    pin: &IdentityPqPublicKey,
    doc: (u64, &[u8]),
    list: (u64, &[u8]),
) -> ContactRecord {
    ContactRecord::new(
        account_id,
        pin.clone(),
        signed(doc.0, doc.1),
        signed(list.0, list.1),
    )
}

/// The contact of the account `pin` is the key of: the tests pin their contacts to Alice or to
/// Bob.
pub(crate) fn contact(
    pin: &IdentityPqPublicKey,
    doc: (u64, &[u8]),
    list: (u64, &[u8]),
) -> ContactRecord {
    let (account_id, _) = [ALICE_SEED, BOB_SEED]
        .into_iter()
        .map(account_of)
        .find(|(_, pinned)| pinned == pin)
        .expect("the pin of Alice or of Bob");
    contact_of(&account_id, pin, doc, list)
}

pub(crate) fn stored(database: &Database, account_id: &AccountId) -> ContactRecord {
    load(database, account_id).unwrap().expect("a contact")
}

pub(crate) fn assert_holds(
    database: &Database,
    account_id: &AccountId,
    doc: (u64, &[u8]),
    list: (u64, &[u8]),
) {
    let held = stored(database, account_id);
    assert_eq!(held.identity_doc().version(), doc.0);
    assert_eq!(held.identity_doc().bytes(), doc.1);
    assert_eq!(held.device_list().version(), list.0);
    assert_eq!(held.device_list().bytes(), list.1);
}

/// The name of a contact record, as the store writes it.
pub(crate) fn record_name(account_id: &AccountId) -> String {
    let mut hex = String::new();
    for byte in account_id.as_bytes() {
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0F)]));
    }
    format!("contact.v1.{hex}")
}

/// An edit of the bytes of a stored record.
pub(crate) type Edit = fn(&mut Vec<u8>);

pub(crate) fn edited(profile: &Profile, account_id: &AccountId, edit: impl FnOnce(&mut Vec<u8>)) {
    let name = record_name(account_id);
    let mut record = profile.database.get(&name).unwrap().unwrap().to_vec();
    edit(&mut record);
    crate::shared::plant_contact_row(&profile.database, &name, &record);
}

pub(crate) fn revoked_key(id: u8) -> RevokedKey {
    (DeviceId::new(id).unwrap(), device_auth_public_key())
}

/// `count` revoked keys in the stored order, under the ids 1 to 127 in turn.
pub(crate) fn revoked(count: usize) -> Vec<RevokedKey> {
    let mut keys: Vec<RevokedKey> = (1..=127_u8).cycle().take(count).map(revoked_key).collect();
    keys.sort_by_key(|(_, key)| key.serialize());
    keys
}

/// Sets bit 255 of `key` in the stored contact of `account`: the right type byte and length, not
/// canonical. The order of the keys stays, because random keys differ before the last byte.
pub(crate) fn damage_key(profile: &Profile, account: &AccountId, (_, key): &RevokedKey) {
    let bytes = key.serialize();
    edited(profile, account, |record| {
        let at = record
            .windows(bytes.len())
            .position(|window| window == bytes)
            .unwrap();
        record[at + bytes.len() - 1] |= 0x80;
    });
}

/// `record` with `keys` as its revoked set; the other parts of its state stay.
pub(crate) fn with_revoked(record: ContactRecord, keys: &[RevokedKey]) -> ContactRecord {
    Holding::of(&record)
        .revoked(keys.to_vec())
        .on(record)
        .unwrap()
}

/// `record` with the reload guard `(allowed, pinned)`; the other parts of its state stay.
pub(crate) fn guarded(
    record: ContactRecord,
    allowed: &[RevokedKey],
    pinned: &[RevokedKey],
) -> ContactRecord {
    Holding::of(&record)
        .guard(allowed.to_vec(), pinned.to_vec())
        .on(record)
        .unwrap()
}

/// The format byte of the stored record.
pub(crate) fn stored_format(profile: &Profile, account_id: &AccountId) -> u8 {
    profile
        .database
        .get(&record_name(account_id))
        .unwrap()
        .unwrap()[0]
}
