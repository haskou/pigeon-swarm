// SPDX-License-Identifier: AGPL-3.0-only
//! The revoked keys a stored contact keeps beside its newest `DeviceList`, the
//! reload guard, and the one place the SDK trusts either unsigned (ADR 0011
//! section 2.6, merge list, points 3 to 5). Only `StoredContact::to_record`
//! writes the revoked set, from keys that `verify` or `learn_from_stale`
//! checked. Read back unsigned, it is trusted: it sits in the `SQLCipher`
//! database, adding keys only revokes (fail closed), deleting them needs the
//! profile key (accepted risk R7, ADR 0002 section 2.10). The store decodes it
//! strictly and never lets it shrink.
//!
//! The reload guard: when the plain rebuild fails or differs from the guarded
//! one, which takes the stored checkpoint ([`super::checkpoint`]), `to_record`
//! stores the allowed and pinned pairs, and the contact is written only if the
//! rebuilt list carries that checkpoint and admits no more than the joined list
//! ([`ensure_rebuilds`]); equal rebuilds are no state and do not load. Edits
//! that admit more: ADR 0011 section 2.8.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{
        DeviceStatus, VerifiedDeviceList,
        reload::{ReloadPairs, StoredCheckpoint},
    },
};
use pigeon_store::error::{ContactError, StoreError};

use super::checkpoint::JoinedCheckpoint;
use crate::error::SdkError;

#[cfg(test)]
mod tests;

/// The device key and the id it was revoked under, or the id it is held under
/// in a reload guard.
pub(super) type RevokedEntry = (DeviceId, DeviceAuthPublicKey);

/// The allowed and the pinned pairs of a reload guard, as the store holds them.
#[derive(Clone, Copy, Default)]
pub(super) struct GuardPairs<'pairs> {
    pub(super) allowed: &'pairs [RevokedEntry],
    pub(super) pinned: &'pairs [RevokedEntry],
}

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
                Err(StoreError::Contact(ContactError::ContactMalformed).into())
            }
        })
        .collect()
}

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

/// The two rebuilds of one newest list that [`with_stored_set`] makes.
struct Rebuilds {
    /// The newest list with the stored revoked entries applied as tombstones at
    /// its version, nothing else.
    plain: Result<VerifiedDeviceList, RecordError>,
    /// The newest list rebuilt from the guard, the stored revoked entries, the
    /// stored checkpoint and the tombstones it already holds; `None` when no
    /// guard was given.
    restricted: Option<Result<VerifiedDeviceList, RecordError>>,
}

/// `newest` with the `stored` revoked entries applied as tombstones at its
/// version, and, when a `guard` is given, `newest` rebuilt from the guard and
/// the `checkpoint` as well. **No signature is checked here**: the entries and the pairs are the
/// ones this profile's own `accept_contact` wrote after the signatures were
/// verified (see the module documentation). This is the one function that
/// calls either unsigned rebuild of `VerifiedDeviceList`.
///
/// Either rebuild can fail with `DeviceListFull`: at the entry cap a joined
/// list keeps the held entries and takes no listed key from a newer list
/// (`VerifiedDeviceList::verify`), so its revoked set plus the newer list's own
/// entries can pass the cap. A key is never dropped to make it fit.
fn with_stored_set(
    newest: VerifiedDeviceList,
    stored: &[RevokedEntry],
    guard: Option<GuardPairs<'_>>,
    checkpoint: &StoredCheckpoint,
) -> Rebuilds {
    if stored.is_empty() && guard.is_none() {
        return Rebuilds {
            plain: Ok(newest),
            restricted: None,
        };
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0011 section 2.6, merge list, point 5): the one place the stored tombstones of a verified contact are applied, no signature checked (module rule)"
    )]
    let applied = newest.with_trusted_revocations(stored);
    let Some(GuardPairs { allowed, pinned }) = guard else {
        return Rebuilds {
            plain: applied,
            restricted: None,
        };
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0011 section 2.6, merge list, point 5): the one place the stored allowed pairs, pinned pairs and tombstones of a verified contact rebuild its list, no signature checked (module rule)"
    )]
    let restricted = newest.restricted_to_allowed_pairs(allowed, pinned, stored, checkpoint);
    Rebuilds {
        plain: applied,
        restricted: Some(restricted),
    }
}

/// `newest` with the revoked `entries` of a deleted contact applied as tombstones, the list of a
/// contact added again: a key the profile held as revoked is never active in it (ADR 0011 section
/// 2.6.7, "The re-add of a deleted account"). **No signature is checked**: the entries are the
/// tombstone of this profile, written from a verified contact.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] with `DeviceListFull` when the entries do not fit next to the list's
/// own: the contact is then refused, never added without them.
pub(super) fn with_deleted_contact_revocations(
    newest: VerifiedDeviceList,
    entries: &[RevokedEntry],
) -> Result<VerifiedDeviceList, SdkError> {
    let no_checkpoint = StoredCheckpoint::new(0, 0, &[])?;
    Ok(with_stored_set(newest, entries, None, &no_checkpoint).plain?)
}

/// The list a load rebuilds from the newest list `newest` and what the record
/// stores: without a `guard`, `newest` with the `stored` entries applied (what
/// a contact that never needed one reads); with one, the rebuild from the guard
/// and the `checkpoint`. Either way the list must carry the `checkpoint`
/// exactly.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] with `DeviceListFull` if, without a guard, the
/// entries do not fit next to the newest list's own ([`ensure_rebuilds`] runs
/// before a record is written, so a stored record never fails here for that
/// reason). `ContactMalformed` if the guard does not rebuild (an allowed pair
/// the newest list does not list under that id, a pin whose key it revokes,
/// sets that do not fit) or if the plain rebuild succeeds and gives the very
/// list the guard gives: a guard is written only when they differ, so such a
/// record is not what this build writes. `ContactMalformed` as well if the
/// rebuilt list does not carry the `checkpoint` (a floor, a count or an
/// `added_at` other than the one the record stores). There is no fallback to
/// the plain rebuild.
pub(super) fn reload(
    newest: VerifiedDeviceList,
    stored: &[RevokedEntry],
    guard: Option<GuardPairs<'_>>,
    checkpoint: &JoinedCheckpoint,
) -> Result<VerifiedDeviceList, SdkError> {
    let Rebuilds { plain, restricted } =
        with_stored_set(newest, stored, guard, &checkpoint.stored()?);
    let rebuilt = match restricted {
        None => plain?,
        Some(restricted) => {
            let restricted =
                restricted.map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
            if plain.is_ok_and(|plain| plain == restricted) {
                return Err(StoreError::Contact(ContactError::ContactMalformed).into());
            }
            restricted
        }
    };
    if checkpoint.is_carried_by(&rebuilt) {
        Ok(rebuilt)
    } else {
        Err(StoreError::Contact(ContactError::ContactMalformed).into())
    }
}

/// The pairs `joined` needs stored beside `newest` (the newest list it
/// accepted, verified alone) and `stored` (its revoked set), or `None` when the
/// plain rebuild already gives the list the pairs would: the plain rebuild
/// fails, or differs from the rebuild with the pairs, exactly when a guard is
/// needed (one state, one encoding).
///
/// # Errors
///
/// [`SdkError::PeerRecord`] with `WrongAccount` or `InvalidJoinState` when
/// `newest` is not the list `joined` was built from, or with the error of a
/// rebuild that fails although the pairs come from `joined` (never for a
/// verified list). The caller writes nothing on an error.
pub(super) fn guard_pairs(
    joined: &VerifiedDeviceList,
    newest: &VerifiedDeviceList,
    stored: &[RevokedEntry],
) -> Result<Option<ReloadPairs>, SdkError> {
    let pairs = joined.reload_pairs(newest)?;
    let keys = stored.iter().chain(pairs.allowed()).chain(pairs.pinned());
    let checkpoint = JoinedCheckpoint::of(joined, keys.map(|(_, key)| key))?;
    let rebuilds = with_stored_set(
        newest.clone(),
        stored,
        Some(GuardPairs {
            allowed: pairs.allowed(),
            pinned: pairs.pinned(),
        }),
        &checkpoint.stored()?,
    );
    let Some(restricted) = rebuilds.restricted.transpose()? else {
        return Err(RecordError::Internal.into());
    };
    let plain_is_enough = rebuilds.plain.is_ok_and(|plain| plain == restricted);
    Ok((!plain_is_enough).then_some(pairs))
}

/// Checks that a contact record with the newest list `newest`, the revoked
/// entries `stored`, the `guard` and the `checkpoint` can be read back, and that what it reads
/// back admits no more than `joined`, the list it was built from (never an
/// equality: a reload may pin a listed key). **Called before any record is
/// written**, so a refusal leaves the held record, which reads back, in place.
///
/// # Errors
///
/// The errors of [`reload`]; `ContactMalformed` if the rebuilt list admits more
/// than `joined`.
pub(super) fn ensure_rebuilds(
    joined: &VerifiedDeviceList,
    newest: VerifiedDeviceList,
    stored: &[RevokedEntry],
    guard: Option<GuardPairs<'_>>,
    checkpoint: &JoinedCheckpoint,
) -> Result<(), SdkError> {
    if reload(newest, stored, guard, checkpoint)?.admits_no_more_than(joined) {
        Ok(())
    } else {
        Err(StoreError::Contact(ContactError::ContactMalformed).into())
    }
}
