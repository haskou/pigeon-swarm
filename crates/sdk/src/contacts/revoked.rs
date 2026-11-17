// SPDX-License-Identifier: AGPL-3.0-only
//! The revoked keys a stored contact keeps beside its newest `DeviceList`, the
//! reload guard that keeps a restart from admitting more than the joined list
//! did, and the one place the SDK trusts either without a signature (ADR 0011
//! section 2.6, merge list, points 3 to 5).
//!
//! **Who writes them.** Only `StoredContact::to_record`, called from
//! `Profile::accept_contact` and from the migration of a format 2 contact in
//! `Profile::read_contact`: the revoked set it writes is the revoked set of the
//! list the contact holds, and every key in that list came from a `DeviceList`
//! whose signatures `VerifiedDeviceList::verify` or
//! `VerifiedDeviceList::learn_from_stale` checked (both, `XEdDSA` first) before
//! the key entered it; the migration verifies the legacy lists the same way. A
//! key from the network never reaches the set otherwise.
//!
//! **Why reading the revoked set back is trusted.** The set sits in the
//! profile's `SQLCipher` database, which only the profile key opens. Whoever
//! can write it can add keys, which only revokes devices (the contact fails
//! closed), or delete keys, which needs the profile key and so already controls
//! the whole profile (it could as well pin a different identity or delete the
//! contact). The one way to delete keys without the profile key is to copy an
//! older valid profile file back over the current one, which also un-revokes
//! the keys learned since: that is the accepted risk R7
//! (`docs/security/threat-model.md`, ADR 0002 section 2.10), the same exposure
//! the stale lists of PS-449 had. The store decodes the set strictly (each key
//! canonical, at most [`pigeon_store::contacts::MAX_REVOKED_KEYS`] entries, one
//! entry per key, nothing trailing), and the contact is still rebuilt from the
//! newest signed bytes, verified again on every load; only the tombstones are
//! applied without a signature. The set never shrinks: the store refuses a
//! replacement that drops a key.
//!
//! **The reload guard** (store format 4). The joined list lives in memory only;
//! a load rebuilds it from the newest signed bytes and the stored set. At the
//! entry cap, or when the joined list holds a live key the newest bytes do not
//! list the same way (a standby key, an omitted key, a key under another id),
//! that rebuild would admit more than the joined list did, and the next list
//! would add keys by the rules of a fresh join. So `to_record` also stores the
//! **allowed pairs** (the active pairs of the joined list that the newest bytes
//! list under the same id, which stay listed) and the **pinned pairs** (every
//! other live entry, under the id the joined list holds it; a pin counts for
//! the cap, takes part in the choice of its id and never holds it) exactly when
//! the plain rebuild fails or differs from the rebuild with the guard. A pinned
//! device is not usable until a newer list the join takes lists it again at or
//! below its id (availability only, fail closed). Both pair sets come from
//! `VerifiedDeviceList::reload_pairs` over the joined list, never from the
//! network; the rebuild with them is [`reload`]. The contact is written only if
//! the rebuilt list admits no more than the joined list ([`ensure_rebuilds`]),
//! and a guard whose two rebuilds are equal is not the encoding of any state,
//! so it does not load.
//!
//! **Direction of an edit** (the profile key class R7 above): adding a pin or
//! moving an allowed pair to the pinned pairs admits less; deleting an allowed
//! pair or a pin, lowering the id of a pin, adding or swapping an allowed pair,
//! and stripping the guard (rewriting a format 4 record as 1 or 3) admit more
//! and need the profile key. Through its writer API the store refuses a
//! replacement that raises the id of a held pin at any version, and one that
//! deletes a held pin at the same version or when it holds a guard itself; a
//! format 1 or 3 replacement at a higher version is proven by this module (the
//! rebuilt list admits no more than the joined list, [`ensure_rebuilds`]), the
//! store cannot count entries.
//!
//! **Format 2 migration.** A profile written by PS-449 holds older signed lists
//! instead. [`learn_legacy_lists`] verifies them (as `learn_from_stale` does) so
//! the caller can write their revocations as a set and drop them.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        AccountKeys,
        device_list::{DeviceStatus, StaleListOutcome, VerifiedDeviceList, reload::ReloadPairs},
    },
};
use pigeon_store::error::{ContactError, StoreError};

use crate::error::SdkError;

#[cfg(test)]
mod tests;

/// The device key and the id it was revoked under, or the id it is held under
/// in a reload guard.
pub(super) type RevokedEntry = (DeviceId, DeviceAuthPublicKey);

/// The allowed and the pinned pairs of a reload guard, as the store holds them.
pub(super) type GuardPairs<'pairs> = (&'pairs [RevokedEntry], &'pairs [RevokedEntry]);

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

/// The two rebuilds of one newest list that [`with_stored_set`] makes.
pub(super) struct Rebuilds {
    /// The newest list with the stored revoked entries applied as tombstones at
    /// its version, nothing else.
    pub(super) plain: Result<VerifiedDeviceList, RecordError>,
    /// The newest list rebuilt from the guard, the stored revoked entries and
    /// the tombstones it already holds; `None` when no guard was given.
    pub(super) restricted: Option<Result<VerifiedDeviceList, RecordError>>,
}

/// `newest` with the `stored` revoked entries applied as tombstones at its
/// version, and, when a `guard` is given, `newest` rebuilt from the guard as
/// well. **No signature is checked here**: the entries and the pairs are the
/// ones this profile's own `accept_contact` wrote after the signatures were
/// verified (see the module documentation). This is the one function that
/// calls either unsigned rebuild of `VerifiedDeviceList`.
///
/// Either rebuild can fail with `DeviceListFull`: at the entry cap a joined
/// list keeps the held entries and takes no listed key from a newer list
/// (`VerifiedDeviceList::verify`), so its revoked set plus the newer list's own
/// entries can pass the cap. A key is never dropped to make it fit.
pub(super) fn with_stored_set(
    newest: VerifiedDeviceList,
    stored: &[RevokedEntry],
    guard: Option<GuardPairs<'_>>,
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
    let Some((allowed, pinned)) = guard else {
        return Rebuilds {
            plain: applied,
            restricted: None,
        };
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0011 section 2.6, merge list, point 5): the one place the stored allowed pairs, pinned pairs and tombstones of a verified contact rebuild its list, no signature checked (module rule)"
    )]
    let restricted = newest.restricted_to_allowed_pairs(allowed, pinned, stored);
    Rebuilds {
        plain: applied,
        restricted: Some(restricted),
    }
}

/// The list a load rebuilds from the newest list `newest` and what the record
/// stores: without a `guard`, `newest` with the `stored` entries applied (what
/// a contact that never needed one reads); with one, the rebuild from the guard.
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
/// record is not what this build writes. There is no fallback to the plain
/// rebuild.
pub(super) fn reload(
    newest: VerifiedDeviceList,
    stored: &[RevokedEntry],
    guard: Option<GuardPairs<'_>>,
) -> Result<VerifiedDeviceList, SdkError> {
    let Rebuilds { plain, restricted } = with_stored_set(newest, stored, guard);
    let Some(restricted) = restricted else {
        return Ok(plain?);
    };
    let restricted = restricted.map_err(|_| StoreError::Contact(ContactError::ContactMalformed))?;
    if plain.is_ok_and(|plain| plain == restricted) {
        return Err(StoreError::Contact(ContactError::ContactMalformed).into());
    }
    Ok(restricted)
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
    let rebuilds = with_stored_set(
        newest.clone(),
        stored,
        Some((pairs.allowed(), pairs.pinned())),
    );
    let Some(restricted) = rebuilds.restricted.transpose()? else {
        return Err(RecordError::Internal.into());
    };
    let plain_is_enough = rebuilds.plain.is_ok_and(|plain| plain == restricted);
    Ok((!plain_is_enough).then_some(pairs))
}

/// Checks that a contact record with the newest list `newest`, the revoked
/// entries `stored` and the `guard` can be read back, and that what it reads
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
) -> Result<(), SdkError> {
    if reload(newest, stored, guard)?.admits_no_more_than(joined) {
        Ok(())
    } else {
        Err(StoreError::Contact(ContactError::ContactMalformed).into())
    }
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
                return Err(StoreError::Contact(ContactError::ContactMalformed).into());
            }
        }
    }
    Ok(list)
}
