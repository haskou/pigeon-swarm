// SPDX-License-Identifier: AGPL-3.0-only
//! The reload guard of a contact record: the pairs a verifier stores beside the newest signed
//! `DeviceList` so it can rebuild the list it joined in memory after a restart without admitting
//! more than that list did (ADR 0011 section 2.6, merge list, points 3 to 5).
//!
//! The guard is the `ReloadPairs` of the `StoredReloadState` of `pigeon-crypto`, which checks its
//! shape: allowed pairs are the `(device id, device key)` pairs active in the joined list that the
//! newest bytes list under the same id, at most [`MAX_ALLOWED_PAIRS`], one per id. Pinned pairs
//! are every other live entry under the id the joined list held it, at most [`MAX_PINNED_PAIRS`],
//! ids may repeat; a pin counts for every cap and room check and is lifted only by a newer list
//! that lists the key live at or below the pinned id. Revoked keys, allowed and pinned pairs hold
//! pairwise different keys and together at most [`MAX_DEVICE_ENTRIES`] entries.
//! Adding a pin admits less; deleting a pin, lowering its id, swapping an allowed pair or stripping
//! the guard admits more and needs the profile key (accepted risk R7 of
//! `docs/security/threat-model.md`). The writer API refuses a raised pin id and a deleted pin at
//! the same version ([`guard_is_followed_by`]). Neither set holds a secret. Direction of each
//! edit: ADR 0011 section 2.6.7, `reload_pairs.rs`.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::reload::ReloadPairs;
use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_DEVICE_ID};

use super::revoked::{KEY_LEN, MAX_REVOKED_KEYS, RevokedKey};

/// A key as the sets order and compare it.
type KeyBytes = [u8; KEY_LEN];

/// A device key and the id it is held under. Public data.
pub type ReloadPair = (DeviceId, DeviceAuthPublicKey);

/// The most allowed pairs: one per device id, `MAX_DEVICE_ID` (127) ids
/// (ADR 0011 section 2.2).
pub const MAX_ALLOWED_PAIRS: usize = MAX_DEVICE_ID as usize;

/// The most pinned pairs: the entry cap of a list, 1024 (ADR 0011 section
/// 2.6). The revoked keys have the same cap ([`MAX_REVOKED_KEYS`]), so a list
/// that fills the cap with either kind of entry still fits.
pub const MAX_PINNED_PAIRS: usize = MAX_DEVICE_ENTRIES;

const _: () = assert!(MAX_PINNED_PAIRS == MAX_REVOKED_KEYS);

/// Whether replacing a record that holds the guard `held` by one that holds
/// `newer` (and the revoked keys `newer_revoked`) keeps what the guard promises.
/// `same_version` is whether the two records hold the same `DeviceList`
/// version; `covered` is whether the floor of the replacement revokes a held
/// key (row D22), which lets that key leave. A held pin `(p, k)` needs:
///
/// - at the same version, `k` pinned in the replacement under an id at or
///   below `p`, revoked there or covered (a pin is lifted only by a newer
///   list);
/// - at any version, no id above `p` for `k`, as a pin or as an allowed
///   pair of the replacement.
///
/// A replacement that holds a guard also keeps every key of the held guard,
/// allowed or pinned, in its allowed pairs, its pinned pairs or its revoked
/// keys, unless it is covered: a key dropped from a guard would come back
/// through the next list by the rules of a fresh join, and a covered key
/// cannot (the floor revokes it). A replacement with no guard at a higher
/// version is proven by the caller (the rebuilt list admits no more than the
/// joined list); the store cannot count entries.
pub(super) fn guard_is_followed_by(
    held: Option<&ReloadPairs>,
    newer: Option<&ReloadPairs>,
    newer_revoked: &[RevokedKey],
    same_version: bool,
    covered: impl Fn(&DeviceAuthPublicKey) -> bool,
) -> bool {
    let Some(held) = held else {
        return true;
    };
    let revoked: BTreeSet<KeyBytes> = newer_revoked
        .iter()
        .map(|(_, key)| key.serialize())
        .collect();
    let allowed_ids = ids_by_key(newer.map_or(&[][..], ReloadPairs::allowed));
    let pinned_ids = ids_by_key(newer.map_or(&[][..], ReloadPairs::pinned));
    let pins_stay = held.pinned().iter().all(|(held_id, key)| {
        let bytes = key.serialize();
        let pinned_at = pinned_ids.get(&bytes).copied();
        let lifted_only_by_a_newer_list = !same_version
            || pinned_at.is_some_and(|device_id| device_id <= held_id.get())
            || revoked.contains(&bytes)
            || covered(key);
        let id_rises = [pinned_at, allowed_ids.get(&bytes).copied()]
            .into_iter()
            .flatten()
            .any(|device_id| device_id > held_id.get());
        lifted_only_by_a_newer_list && !id_rises
    });
    let keys_stay = newer.is_none()
        || held.allowed().iter().chain(held.pinned()).all(|(_, key)| {
            let bytes = key.serialize();
            allowed_ids.contains_key(&bytes)
                || pinned_ids.contains_key(&bytes)
                || revoked.contains(&bytes)
                || covered(key)
        });
    pins_stay && keys_stay
}

/// The id each key of `pairs` is held under.
fn ids_by_key(pairs: &[ReloadPair]) -> BTreeMap<KeyBytes, u8> {
    pairs
        .iter()
        .map(|(device_id, key)| (key.serialize(), device_id.get()))
        .collect()
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
    use pigeon_crypto::mothers::{account_keys_a, device_auth_public_key};
    use pigeon_store_charter::StoreCharter;

    use super::*;

    fn pair(id: u8) -> ReloadPair {
        (
            DeviceId::new(id).expect("valid id"),
            device_auth_public_key(),
        )
    }

    /// The guard of `allowed` and `pinned`, made the way the load path makes one
    /// (the state it belongs to holds every key at version 1).
    fn guard(mut allowed: Vec<ReloadPair>, mut pinned: Vec<ReloadPair>) -> ReloadPairs {
        allowed.sort_by_key(|(_, key)| key.serialize());
        pinned.sort_by_key(|(_, key)| key.serialize());
        let added_at = allowed
            .iter()
            .chain(&pinned)
            .map(|(_, key)| (*key, 1))
            .collect();
        let account_id = *account_keys_a().expect("account keys").account_id();
        StoredReloadState::from_store(
            &account_id,
            Vec::new(),
            Some((allowed, pinned)),
            0,
            0,
            added_at,
            &StoreCharter::mint(),
        )
        .expect("a guard of the stored form")
        .guard()
        .cloned()
        .expect("a guard")
    }

    fn uncovered(_: &DeviceAuthPublicKey) -> bool {
        false
    }

    fn held_with_pin(pin: ReloadPair) -> ReloadPairs {
        guard(Vec::new(), vec![pin])
    }

    #[test]
    fn a_pin_lifted_by_a_newer_version_is_followed_and_by_the_same_version_is_not() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        let lifted = guard(vec![pin], Vec::new());
        assert!(guard_is_followed_by(
            Some(&held),
            Some(&lifted),
            &[],
            false,
            uncovered
        ));
        assert!(!guard_is_followed_by(
            Some(&held),
            Some(&lifted),
            &[],
            true,
            uncovered
        ));
    }

    #[test]
    fn a_pin_revoked_by_the_replacement_is_followed_at_the_same_version() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        assert!(guard_is_followed_by(
            Some(&held),
            None,
            &[pin],
            true,
            uncovered
        ));
    }

    #[test]
    fn a_pin_whose_id_rises_is_not_followed_as_a_pin_or_as_an_allowed_pair() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        let higher = (DeviceId::new(6).expect("id"), pin.1);
        let pinned_higher = guard(Vec::new(), vec![higher]);
        let allowed_higher = guard(vec![higher], Vec::new());
        for newer in [&pinned_higher, &allowed_higher] {
            assert!(!guard_is_followed_by(
                Some(&held),
                Some(newer),
                &[],
                false,
                uncovered
            ));
        }
    }

    #[test]
    fn a_guard_that_drops_a_held_key_is_not_followed_and_one_with_no_held_guard_always_is() {
        let (allowed, pin) = (pair(1), pair(5));
        let held = guard(vec![allowed], vec![pin]);
        let drops_the_pin = guard(vec![allowed], Vec::new());
        assert!(!guard_is_followed_by(
            Some(&held),
            Some(&drops_the_pin),
            &[],
            false,
            uncovered
        ));
        assert!(guard_is_followed_by(
            None,
            Some(&drops_the_pin),
            &[],
            true,
            uncovered
        ));
    }

    #[test]
    fn a_covered_pin_may_leave_at_the_same_version_and_from_a_replacement_guard() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        let empty = guard(Vec::new(), Vec::new());
        let bytes = pin.1.serialize();
        let covers_the_pin = |key: &DeviceAuthPublicKey| key.serialize() == bytes;
        for same_version in [true, false] {
            assert!(guard_is_followed_by(
                Some(&held),
                Some(&empty),
                &[],
                same_version,
                covers_the_pin
            ));
            assert!(!guard_is_followed_by(
                Some(&held),
                Some(&empty),
                &[],
                same_version,
                uncovered
            ));
        }
    }
}
