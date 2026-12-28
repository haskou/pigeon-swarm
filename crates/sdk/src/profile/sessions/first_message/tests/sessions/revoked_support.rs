// SPDX-License-Identifier: AGPL-3.0-only
//! Scenes shared by the tests of the revoked sessions (ADR 0011 section 2.6
//! point 6.5): lists that revoke a party's device key, rows planted under a
//! key, and the names a profile file holds. Real profiles, real signed lists;
//! only the planting of a row writes the database directly, the way a crash or
//! an older build would have left it.

use pigeon_crypto::{device_auth::DeviceAuthPublicKey, session::record::SessionRecordKeyPrefix};

use super::{confirmation::alices_list, *};
use crate::contacts::StoredContact;

/// The text every session row name starts with (`pigeon_store::sessions`).
const SESSION_ROW_PREFIX: &str = "session.v1.";

/// The device key of `party`.
pub(super) fn key_of(party: &Party) -> DeviceAuthPublicKey {
    party.profile.signer().public_key().unwrap()
}

/// A list of `party`'s account at `version` that revokes its device key and
/// gives its id to nobody.
pub(super) fn revoking_list(party: &Party, version: u64) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    let key = key_of(party);
    devices.add(party.account.device_id(), key).unwrap();
    devices.revoke(&key).unwrap();
    alices_list(party, version, &devices)
}

/// A list of `party`'s account at `version` that revokes its device key and
/// gives its id to a new device; returns the list and the new device's key.
pub(super) fn id_reuse_list(party: &Party, version: u64) -> (Vec<u8>, DeviceAuthPublicKey) {
    let mut devices = DeviceSet::new();
    let key = key_of(party);
    devices.add(party.account.device_id(), key).unwrap();
    devices.revoke(&key).unwrap();
    let newcomer = pigeon_crypto::mothers::device_auth_public_key();
    devices.add(party.account.device_id(), newcomer).unwrap();
    (alices_list(party, version, &devices), newcomer)
}

/// A list of `party`'s account at `version` in which a newer device holds the id
/// of `party` and `party`'s own key is a standby key (not revoked, not active).
pub(super) fn standby_list(party: &Party, version: u64) -> Vec<u8> {
    let own = key_of(party);
    let mut kept = DeviceSet::new();
    kept.add(party.account.device_id(), own).unwrap();
    // The larger key of two that hold one id is the active one: draw until the
    // newcomer is larger than `party`'s key.
    let newcomer = loop {
        let candidate = pigeon_crypto::mothers::device_auth_public_key();
        if candidate.serialize() > own.serialize() {
            break candidate;
        }
    };
    let mut other = DeviceSet::new();
    other.add(party.account.device_id(), newcomer).unwrap();
    alices_list(party, version, &kept.merge(&other).unwrap())
}

/// `learner` accepts `list` as a list served for `of`.
pub(super) fn learn(learner: &Party, of: &Party, list: &[u8]) -> Result<StoredContact, SdkError> {
    learner
        .profile
        .accept_contact_crypto(&of.account_id(), &of.identity_doc, list)
}

/// The name of the session row of `party`'s device, as `learner` stores it.
pub(super) fn row_name_of(party: &Party) -> String {
    row_name(&SessionRecordAddress::of(&party.remote()).unwrap())
}

/// The name a session row of `key` of `account` has under device id `id`. Pins
/// the layout the deletion relies on: it must equal the name of a real row.
pub(super) fn row_name_under(account: &AccountId, key: &DeviceAuthPublicKey, id: u8) -> String {
    format!(
        "{SESSION_ROW_PREFIX}{}{id}",
        SessionRecordKeyPrefix::of(account, key).as_str()
    )
}

/// The name that ends the range of `key`'s rows: the separator after the key
/// part replaced by the byte that follows it. It is not a row of the key.
pub(super) fn range_end_name(account: &AccountId, key: &DeviceAuthPublicKey) -> String {
    let prefix = format!(
        "{SESSION_ROW_PREFIX}{}",
        SessionRecordKeyPrefix::of(account, key).as_str()
    );
    format!("{}/", prefix.trim_end_matches('.'))
}

/// A name that sorts just before the range of `key`'s rows.
pub(super) fn name_before_range(account: &AccountId, key: &DeviceAuthPublicKey) -> String {
    let prefix = format!(
        "{SESSION_ROW_PREFIX}{}",
        SessionRecordKeyPrefix::of(account, key).as_str()
    );
    format!("{}-1", prefix.trim_end_matches('.'))
}

/// The value of the row at `name`, as stored.
pub(super) fn value_at(owner: &Party, name: &str) -> Option<Vec<u8>> {
    owner
        .profile
        .database
        .get(name)
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

/// Writes `value` at `name` with no check. A session row name goes through the
/// one reviewed planting site ([`Party::plant_row_at`]): the generic writers
/// refuse the sessions namespace.
pub(super) fn plant(owner: &Party, name: &str, value: &[u8]) {
    if name.starts_with(SESSION_ROW_PREFIX) {
        owner.plant_row_at(name, value);
    } else if name.starts_with("contact.v1.") {
        pigeon_store::contacts::plant_bytes_for_a_test(&owner.profile.database, name, value)
            .unwrap();
    } else if name.starts_with("grant.v1.") {
        pigeon_store::received_grants::plant_row_for_a_test(&owner.profile.database, name, value)
            .unwrap();
    } else {
        owner.profile.database.put(name, value).unwrap();
    }
}

/// Every record name of the profile file, in order.
pub(super) fn all_names(owner: &Party) -> Vec<String> {
    owner.profile.database.names_with_prefix("").unwrap()
}

/// Every record of the profile file, name and value, in name order: what a
/// refused step must leave exactly as it was. The own mailbox that a reader has is made first.
pub(super) fn snapshot(owner: &Party) -> Vec<(String, Vec<u8>)> {
    owner.profile.use_for_tests(b"public");
    all_names(owner)
        .into_iter()
        .map(|name| {
            let value = value_at(owner, &name).unwrap();
            (name, value)
        })
        .collect()
}

/// The names of the session rows that `key` of `account` holds, under any id.
pub(super) fn rows_of_key(
    owner: &Party,
    account: &AccountId,
    key: &DeviceAuthPublicKey,
) -> Vec<String> {
    let prefix = format!(
        "{SESSION_ROW_PREFIX}{}",
        SessionRecordKeyPrefix::of(account, key).as_str()
    );
    owner.profile.database.names_with_prefix(&prefix).unwrap()
}

#[tokio::test]
async fn the_row_name_helper_names_the_row_of_a_real_session() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"hello").await.unwrap();

    let named = row_name_under(
        &bob.account_id(),
        &key_of(&bob),
        bob.account.device_id().get(),
    );

    assert_eq!(named, row_name_of(&bob));
    assert!(value_at(&alice, &named).is_some());
}
