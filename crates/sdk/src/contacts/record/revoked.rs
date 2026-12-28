// SPDX-License-Identifier: AGPL-3.0-only
//! The state a stored contact keeps beside its newest `DeviceList` (the revoked keys, the reload
//! guard and the checkpoint), and the one place the SDK reads it unsigned (ADR 0011 section 2.6,
//! merge list, points 3 to 5). `StoredContact::to_record` takes it from the joined list through
//! `VerifiedDeviceList::reload_state`, from keys that `verify` or `learn_from_stale` checked; the
//! store makes it from its rows, so this crate names no raw set of either kind. Read back
//! unsigned, it is trusted: it sits in the `SQLCipher` database, adding keys only revokes (fail
//! closed), deleting them needs the profile key (accepted risk R7, ADR 0002 section 2.10). The
//! store decodes it strictly and never lets it shrink.
//!
//! The reload guard: when the plain rebuild fails or differs from the guarded one,
//! `reload_state` includes the allowed and pinned pairs, and the contact is written only if the
//! rebuilt list carries the stored checkpoint and admits no more than the joined list
//! ([`ensure_rebuilds`]); equal rebuilds are no state and do not load. Edits that admit more:
//! ADR 0011 section 2.8.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{
        DeviceStatus, VerifiedDeviceList,
        reload::{StoredReloadState, StoredRevocations},
    },
};
use pigeon_store::error::{ContactError, StoreError};

use crate::error::SdkError;

#[cfg(test)]
mod tests;

/// The device key and the id it was revoked under, or the id it is held under
/// in a reload guard.
pub(super) type RevokedEntry = (DeviceId, DeviceAuthPublicKey);

/// The keys `held` holds live (active, standby or pinned) that `joined` no
/// longer holds at all, each under the id `held` gives it, in ascending key
/// order. A join drops a live key only when a floor revokes it (spec §3.10.4
/// point 7.2), so these are the revocations a floor implied, which leave no
/// tombstone in `joined`.
pub(super) fn dropped_live(
    held: &VerifiedDeviceList,
    joined: &VerifiedDeviceList,
) -> Vec<RevokedEntry> {
    held.devices()
        .statuses()
        .into_iter()
        .filter_map(|(key, status)| match status {
            DeviceStatus::Active(device_id) | DeviceStatus::Standby(device_id) => joined
                .devices()
                .status(&key)
                .is_none()
                .then_some((device_id, key)),
            DeviceStatus::Revoked(_) => None,
        })
        .collect()
}

/// How many keys `joined` holds live (active, standby or pinned) that `held`
/// holds in no state: the devices the contact added since. A key `held` holds
/// in any state, a pinned or a revoked one included, is known. A key a floor
/// dropped is forgotten, so a list that names it again adds it (spec §3.10.4
/// point 7.8). The count saturates.
pub(super) fn newly_listed(held: &VerifiedDeviceList, joined: &VerifiedDeviceList) -> u32 {
    let added = joined
        .devices()
        .statuses()
        .into_iter()
        .filter(|(key, status)| match status {
            DeviceStatus::Active(_) | DeviceStatus::Standby(_) => {
                held.devices().status(key).is_none()
            }
            DeviceStatus::Revoked(_) => false,
        })
        .count();
    u32::try_from(added).unwrap_or(u32::MAX)
}

/// `newest` with the revoked entries of a deleted contact applied as tombstones, the list of a
/// contact added again: a key the profile held as revoked is never active in it (ADR 0011 section
/// 2.6.7, "The re-add of a deleted account"). **No signature is checked**: the entries are the
/// tombstone of this profile, written from a verified contact, and only the store can make them
/// (`StoredRevocations`).
///
/// # Errors
///
/// [`SdkError::PeerRecord`] with `DeviceListFull` when the entries do not fit next to the list's
/// own: the contact is then refused, never added without them.
pub(super) fn with_deleted_contact_revocations(
    newest: VerifiedDeviceList,
    revoked: &StoredRevocations,
) -> Result<VerifiedDeviceList, SdkError> {
    if revoked.entries().is_empty() {
        return Ok(newest);
    }
    Ok(newest.with_trusted_revocations(revoked)?)
}

/// The list a load rebuilds from the newest list `newest` and the state its record stores: without
/// a guard, `newest` with the revoked entries applied (what a contact that never needed one
/// reads); with one, the rebuild from the guard, the revoked entries and the checkpoint. **No
/// signature is checked here**: the state is the one this profile's own `accept_contact` wrote
/// after the signatures were verified, read back by the store (see the module documentation).
/// Either way the list must carry the checkpoint exactly.
///
/// Either rebuild can fail with `DeviceListFull`: at the entry cap a joined list keeps the held
/// entries and takes no listed key from a newer list (`VerifiedDeviceList::verify`), so its revoked
/// set plus the newer list's own entries can pass the cap. A key is never dropped to make it fit.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] with `DeviceListFull` if, without a guard, the entries do not fit next
/// to the newest list's own ([`ensure_rebuilds`] runs before a record is written, so a stored
/// record never fails here for that reason). `ContactMalformed` if the guard does not rebuild (an
/// allowed pair the newest list does not list under that id, a pin whose key it revokes, sets that
/// do not fit) or if the plain rebuild succeeds and gives the very list the guard gives: a guard is
/// written only when they differ, so such a record is not what this build writes.
/// `ContactMalformed` as well if the rebuilt list does not carry the checkpoint (a floor, a count
/// or an `added_at` other than the one the record stores). There is no fallback to the plain
/// rebuild.
pub(super) fn reload(
    newest: VerifiedDeviceList,
    state: &StoredReloadState,
) -> Result<VerifiedDeviceList, SdkError> {
    let revoked = state.revocations();
    let rebuilt = if state.guard().is_none() {
        if revoked.entries().is_empty() {
            newest
        } else {
            newest.with_trusted_revocations(revoked)?
        }
    } else {
        let restricted = newest
            .restricted_to_allowed_pairs(state)
            .map_err(|_| malformed())?;
        let plain = newest.with_trusted_revocations(revoked);
        if plain.is_ok_and(|plain| plain == restricted) {
            return Err(malformed());
        }
        restricted
    };
    if state.is_carried_by(&rebuilt) {
        Ok(rebuilt)
    } else {
        Err(malformed())
    }
}

/// Checks that a contact record with the newest list `newest` and the stored `state` can be read
/// back, and that what it reads back admits no more than `joined`, the list it was built from
/// (never an equality: a reload may pin a listed key). **Called before any record is written**, so
/// a refusal leaves the held record, which reads back, in place.
///
/// # Errors
///
/// The errors of [`reload`]; `ContactMalformed` if the rebuilt list admits more than `joined`.
pub(super) fn ensure_rebuilds(
    joined: &VerifiedDeviceList,
    newest: VerifiedDeviceList,
    state: &StoredReloadState,
) -> Result<(), SdkError> {
    if reload(newest, state)?.admits_no_more_than(joined) {
        Ok(())
    } else {
        Err(malformed())
    }
}

/// The one error of a record that does not read back as this build writes it.
fn malformed() -> SdkError {
    StoreError::Contact(ContactError::ContactMalformed).into()
}
