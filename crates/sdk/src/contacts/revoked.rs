// SPDX-License-Identifier: AGPL-3.0-only
//! The revoked keys a stored contact keeps beside its newest `DeviceList`
//! (PS-464), and the one place the SDK trusts them without a signature.
//!
//! **Who writes the set.** Only `StoredContact::to_record`, called from
//! `Profile::accept_contact` and from the migration of a format 2 contact in
//! `Profile::read_contact`: the set it writes is the revoked set of the list
//! the contact holds, and every key in that list came from a `DeviceList` whose
//! signatures `VerifiedDeviceList::verify` or
//! `VerifiedDeviceList::learn_from_stale` checked (both, `XEdDSA` first) before
//! the key entered it; the migration verifies the legacy lists the same way. A
//! key from the network never reaches the set otherwise.
//!
//! **Why reading it back is trusted.** The set sits in the profile's
//! `SQLCipher` database, which only the profile key opens. Whoever can write
//! it can add keys, which only revokes devices (the contact fails closed), or
//! delete keys, which needs the profile key and so already controls the whole
//! profile (it could as well pin a different identity or delete the contact).
//! The one way to delete keys without the profile key is to copy an older valid
//! profile file back over the current one, which also un-revokes the keys
//! learned since: that is the accepted risk R7 (`docs/security/threat-model.md`,
//! ADR 0002 section 2.10), the same exposure the PS-449 stale lists had.
//! The store decodes the set strictly (each key canonical, at most
//! [`pigeon_store::contacts::MAX_REVOKED_KEYS`] entries, one entry per key,
//! nothing trailing), and the contact is still rebuilt from the newest signed
//! bytes, verified again on every load; only the tombstones are applied
//! without a signature. The set never shrinks: the store refuses a replacement
//! that drops a key.
//!
//! **Format 2 migration.** A profile written by PS-449 holds older signed
//! lists instead. [`learn_legacy_lists`] verifies them (as `learn_from_stale`
//! does) so the caller can write their revocations as a set and drop them.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        AccountKeys,
        device_list::{DeviceStatus, StaleListOutcome, VerifiedDeviceList},
    },
};
use pigeon_store::error::StoreError;

use crate::error::SdkError;

/// The device key and the id it was revoked under.
pub(super) type RevokedEntry = (DeviceId, DeviceAuthPublicKey);

/// The revoked entries of `list`, in ascending key order: the set a contact
/// stores. It is a superset of the set the list was rebuilt from, because
/// [`with_stored_set`] and every join keep tombstones.
///
/// # Errors
///
/// `ContactMalformed` if the list names a revoked key that does not read back
/// as revoked, which a verified list never does.
pub(super) fn revoked_set(list: &VerifiedDeviceList) -> Result<Vec<RevokedEntry>, SdkError> {
    list.devices()
        .revoked()
        .into_iter()
        .map(|key| match list.devices().status(&key) {
            Some(DeviceStatus::Revoked(device_id)) => Ok((device_id, key)),
            Some(DeviceStatus::Active(_) | DeviceStatus::Standby(_)) | None => {
                Err(StoreError::ContactMalformed.into())
            }
        })
        .collect()
}

/// `newest` with the `stored` revoked entries applied as tombstones at its
/// version. **No signature is checked here**: the set is the one this
/// profile's own `accept_contact` wrote after the signatures were verified
/// (see the module documentation).
///
/// # Errors
///
/// [`SdkError::PeerRecord`] with `DeviceListFull` if the entries do not fit
/// next to the newest list's own. That can happen: at the entry cap a joined
/// list keeps the held entries and takes no listed key from a newer list
/// (`VerifiedDeviceList::verify`), so its revoked set plus the newer list's own
/// entries can pass the cap. [`ensure_rebuilds`] runs before a record is
/// written, so a stored record never fails here for that reason; a key is never
/// dropped to make it fit.
pub(super) fn with_stored_set(
    newest: VerifiedDeviceList,
    stored: &[RevokedEntry],
) -> Result<VerifiedDeviceList, SdkError> {
    if stored.is_empty() {
        return Ok(newest);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-960): the one place the stored tombstones of a verified contact are applied, no signature checked (module rule)"
    )]
    let applied = newest.with_trusted_revocations(stored);
    Ok(applied?)
}

/// Checks that a contact record with the newest list `newest_bytes` and the
/// revoked entries `set` can be read back: the newest list verifies and the set
/// applies to it (see [`with_stored_set`]). **Called before any record is
/// written**, so a refusal leaves the held record, which reads back, in place.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] with `DeviceListFull` when the entries do not fit
/// next to the newest list's own, or the error of verifying the bytes.
pub(super) fn ensure_rebuilds(
    newest_bytes: &[u8],
    keys: &AccountKeys,
    set: &[RevokedEntry],
) -> Result<(), SdkError> {
    let newest = VerifiedDeviceList::verify(newest_bytes, keys, None)?;
    with_stored_set(newest, set).map(drop)
}

/// The list the contact holds after it learns the `legacy` lists (older signed
/// `DeviceList` bytes a format 2 record holds), in order, on top of `list`.
/// Each must teach a revocation the ones before it do not: the PS-449 encoder
/// stored no other kind. Both signatures of each list are verified.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] when a list does not verify; `ContactMalformed`
/// for a list that teaches nothing or is newer than `list`.
pub(super) fn learn_legacy_lists(
    list: VerifiedDeviceList,
    keys: &AccountKeys,
    legacy: &[Vec<u8>],
) -> Result<VerifiedDeviceList, SdkError> {
    let mut list = list;
    for bytes in legacy {
        match VerifiedDeviceList::learn_from_stale(bytes, keys, &list)? {
            StaleListOutcome::Learned(learned) => list = learned,
            StaleListOutcome::NothingNew | StaleListOutcome::NotStale => {
                return Err(StoreError::ContactMalformed.into());
            }
        }
    }
    Ok(list)
}
