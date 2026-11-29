// SPDX-License-Identifier: AGPL-3.0-only
//! The reload guard of a contact record: the pairs a verifier stores beside the newest signed
//! `DeviceList` so it can rebuild the list it joined in memory after a restart without admitting
//! more than that list did (ADR 0011 section 2.6, merge list, points 3 to 5).
//!
//! Allowed pairs are the `(device id, device key)` pairs active in the joined list that the newest
//! bytes list under the same id, at most [`MAX_ALLOWED_PAIRS`], one per id. Pinned pairs are every
//! other live entry under the id the joined list held it, at most [`MAX_PINNED_PAIRS`], ids may
//! repeat; a pin counts for every cap and room check and is lifted only by a newer list that
//! lists the key live at or below the pinned id. Revoked keys, allowed and pinned pairs hold
//! pairwise different keys and together at most [`MAX_DEVICE_ENTRIES`] entries.
//! Adding a pin admits less; deleting a pin, lowering its id, swapping an allowed pair or stripping
//! the guard admits more and needs the profile key (accepted risk R7 of
//! `docs/security/threat-model.md`). The writer API refuses a raised pin id and a deleted pin at
//! the same version ([`ReloadGuard::is_followed_by`]). Neither set holds a secret. Direction of
//! each edit: ADR 0011 section 2.6.7, `reload_pairs.rs`.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_DEVICE_ID};

use super::revoked::{KEY_LEN, MAX_REVOKED_KEYS, RevokedKeys};
use crate::error::{ContactError, StoreError};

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

/// A key as the sets order and compare it.
type KeyBytes = [u8; KEY_LEN];

/// The allowed and the pinned pairs of one contact record (see the module
/// documentation). Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct ReloadGuard {
    // Visible to the tests of the codec, which build a guard the constructors
    // refuse to check that `decode` refuses it as well.
    pub(super) allowed: Vec<ReloadPair>,
    pub(super) pinned: Vec<ReloadPair>,
}

impl ReloadGuard {
    /// The guard of `allowed` and `pinned`, each in any order.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when a key repeats within a set, two
    /// allowed pairs share an id, or a count passes its cap. A key in both sets
    /// is [`ReloadGuard::fits`]'s to refuse, beside the revoked keys.
    pub(super) fn new(
        mut allowed: Vec<ReloadPair>,
        mut pinned: Vec<ReloadPair>,
    ) -> Result<Self, StoreError> {
        allowed.sort_by_key(|(_, key)| key.serialize());
        pinned.sort_by_key(|(_, key)| key.serialize());
        Self::from_ascending(allowed, pinned)
    }

    /// The guard of two sets that are already in the stored form: strictly
    /// ascending by key, the allowed ids distinct.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when an order is not strictly
    /// ascending, an allowed id repeats or a count passes its cap.
    pub(super) fn from_ascending(
        allowed: Vec<ReloadPair>,
        pinned: Vec<ReloadPair>,
    ) -> Result<Self, StoreError> {
        let allowed_ascending = is_ascending(&allowed);
        let pinned_ascending = is_ascending(&pinned);
        let ids: BTreeSet<u8> = allowed
            .iter()
            .map(|(device_id, _)| device_id.get())
            .collect();
        let ids_distinct = ids.len() == allowed.len();
        let within_caps = allowed.len() <= MAX_ALLOWED_PAIRS && pinned.len() <= MAX_PINNED_PAIRS;
        if allowed_ascending && pinned_ascending && ids_distinct && within_caps {
            Ok(Self { allowed, pinned })
        } else {
            Err(StoreError::Contact(ContactError::ContactMalformed))
        }
    }

    /// The allowed pairs, in ascending key order, one per device id.
    #[must_use]
    pub fn allowed(&self) -> &[ReloadPair] {
        &self.allowed
    }

    /// The pinned pairs, in ascending key order; an id may repeat.
    #[must_use]
    pub fn pinned(&self) -> &[ReloadPair] {
        &self.pinned
    }

    /// Checks the guard against the revoked keys of the same record: no key in
    /// two of the three sets, and at most [`MAX_DEVICE_ENTRIES`] entries in all.
    /// Run whichever of the two is set second, and at decode.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when the guard does not fit.
    pub(super) fn fits(&self, revoked: &RevokedKeys) -> Result<(), StoreError> {
        let revoked = revoked.as_slice();
        if self.allowed.len() + self.pinned.len() + revoked.len() > MAX_DEVICE_ENTRIES {
            return Err(StoreError::Contact(ContactError::ContactMalformed));
        }
        let mut keys = BTreeSet::new();
        let mut all = revoked.iter().chain(&self.allowed).chain(&self.pinned);
        if all.all(|(_, key)| keys.insert(key.serialize())) {
            Ok(())
        } else {
            Err(StoreError::Contact(ContactError::ContactMalformed))
        }
    }

    /// Whether replacing a record that holds `held` by one that holds `newer`
    /// (and the revoked keys `newer_revoked`) keeps what the guard promises.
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
    pub(super) fn is_followed_by(
        held: Option<&Self>,
        newer: Option<&Self>,
        newer_revoked: &RevokedKeys,
        same_version: bool,
        covered: impl Fn(&KeyBytes) -> bool,
    ) -> bool {
        let Some(held) = held else {
            return true;
        };
        let revoked: BTreeSet<KeyBytes> = newer_revoked
            .as_slice()
            .iter()
            .map(|(_, key)| key.serialize())
            .collect();
        let allowed_ids = ids_by_key(newer.map_or(&[][..], |guard| &guard.allowed));
        let pinned_ids = ids_by_key(newer.map_or(&[][..], |guard| &guard.pinned));
        let pins_stay = held.pinned.iter().all(|(held_id, key)| {
            let bytes = key.serialize();
            let pinned_at = pinned_ids.get(&bytes).copied();
            let lifted_only_by_a_newer_list = !same_version
                || pinned_at.is_some_and(|device_id| device_id <= held_id.get())
                || revoked.contains(&bytes)
                || covered(&bytes);
            let id_rises = [pinned_at, allowed_ids.get(&bytes).copied()]
                .into_iter()
                .flatten()
                .any(|device_id| device_id > held_id.get());
            lifted_only_by_a_newer_list && !id_rises
        });
        let keys_stay = newer.is_none()
            || held.allowed.iter().chain(&held.pinned).all(|(_, key)| {
                let bytes = key.serialize();
                allowed_ids.contains_key(&bytes)
                    || pinned_ids.contains_key(&bytes)
                    || revoked.contains(&bytes)
                    || covered(&bytes)
            });
        pins_stay && keys_stay
    }
}

/// Whether `pairs` are strictly ascending by serialized key.
fn is_ascending(pairs: &[ReloadPair]) -> bool {
    pairs
        .windows(2)
        .all(|pair| pair[0].1.serialize() < pair[1].1.serialize())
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
    use pigeon_crypto::device_auth::DeviceAuthKey;

    use super::*;

    fn pair(id: u8) -> ReloadPair {
        (
            DeviceId::new(id).expect("valid id"),
            DeviceAuthKey::generate_for_tests()
                .expect("key")
                .public_key()
                .expect("public"),
        )
    }

    fn revoked(pairs: Vec<ReloadPair>) -> RevokedKeys {
        RevokedKeys::new(pairs).expect("within the cap")
    }

    #[test]
    fn a_guard_is_ordered_by_key_whatever_the_order_given() {
        let (allowed, pinned): (Vec<_>, Vec<_>) =
            ((1..=4).map(pair).collect(), (5..=9).map(pair).collect());
        let guard = ReloadGuard::new(allowed.clone(), pinned.clone()).expect("fits");
        let mut expected = (allowed, pinned);
        expected.0.sort_by_key(|(_, key)| key.serialize());
        expected.1.sort_by_key(|(_, key)| key.serialize());
        assert_eq!(guard.allowed(), expected.0.as_slice());
        assert_eq!(guard.pinned(), expected.1.as_slice());
    }

    #[test]
    fn two_pins_under_one_id_are_one_guard_and_two_allowed_pairs_under_one_id_are_refused() {
        assert!(ReloadGuard::new(Vec::new(), vec![pair(2), pair(2)]).is_ok());
        assert_eq!(
            ReloadGuard::new(vec![pair(2), pair(2)], Vec::new()).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
    }

    #[test]
    fn a_guard_over_the_caps_or_with_a_repeated_key_cannot_be_built() {
        let too_many_allowed: Vec<_> = (0..=MAX_ALLOWED_PAIRS).map(|_| pair(1)).collect();
        let too_many_pinned: Vec<_> = (0..=MAX_PINNED_PAIRS).map(|_| pair(1)).collect();
        let repeated = pair(3);
        for (allowed, pinned) in [
            (too_many_allowed, Vec::new()),
            (Vec::new(), too_many_pinned),
            (
                Vec::new(),
                vec![repeated, (DeviceId::new(4).expect("id"), repeated.1)],
            ),
        ] {
            assert_eq!(
                ReloadGuard::new(allowed, pinned).err(),
                Some(StoreError::Contact(ContactError::ContactMalformed))
            );
        }
    }

    #[test]
    fn the_stored_form_must_be_ascending_in_both_sets() {
        let guard = ReloadGuard::new(vec![pair(1), pair(2)], vec![pair(3), pair(4)]).expect("fits");
        let swap = |pairs: &[ReloadPair]| vec![pairs[1], pairs[0]];
        assert_eq!(
            ReloadGuard::from_ascending(swap(guard.allowed()), guard.pinned().to_vec()).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        assert_eq!(
            ReloadGuard::from_ascending(guard.allowed().to_vec(), swap(guard.pinned())).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
    }

    #[test]
    fn a_guard_fits_only_beside_revoked_keys_of_other_keys_and_within_the_entry_cap() {
        let guard = ReloadGuard::new(vec![pair(1)], vec![pair(2)]).expect("fits");
        assert!(guard.fits(&revoked(vec![pair(3)])).is_ok());
        assert_eq!(
            guard.fits(&revoked(vec![guard.allowed()[0]])).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        assert_eq!(
            guard.fits(&revoked(vec![guard.pinned()[0]])).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        let shared = pair(4);
        let in_both_sets = ReloadGuard::new(vec![shared], vec![shared]).expect("a guard");
        assert_eq!(
            in_both_sets.fits(&RevokedKeys::empty()).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
        let at_the_cap = revoked((0..MAX_DEVICE_ENTRIES - 2).map(|_| pair(9)).collect());
        let over = revoked((0..MAX_DEVICE_ENTRIES - 1).map(|_| pair(9)).collect());
        assert!(guard.fits(&at_the_cap).is_ok());
        assert_eq!(
            guard.fits(&over).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
    }

    fn uncovered(_: &KeyBytes) -> bool {
        false
    }

    fn held_with_pin(pin: ReloadPair) -> ReloadGuard {
        ReloadGuard::new(Vec::new(), vec![pin]).expect("fits")
    }

    #[test]
    fn a_pin_lifted_by_a_newer_version_is_followed_and_by_the_same_version_is_not() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        let lifted = ReloadGuard::new(vec![pin], Vec::new()).expect("fits");
        let none = RevokedKeys::empty();
        assert!(ReloadGuard::is_followed_by(
            Some(&held),
            Some(&lifted),
            &none,
            false,
            uncovered
        ));
        assert!(!ReloadGuard::is_followed_by(
            Some(&held),
            Some(&lifted),
            &none,
            true,
            uncovered
        ));
    }

    #[test]
    fn a_pin_revoked_by_the_replacement_is_followed_at_the_same_version() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        let revoked = revoked(vec![pin]);
        assert!(ReloadGuard::is_followed_by(
            Some(&held),
            None,
            &revoked,
            true,
            uncovered
        ));
    }

    #[test]
    fn a_pin_whose_id_rises_is_not_followed_as_a_pin_or_as_an_allowed_pair() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        let higher = (DeviceId::new(6).expect("id"), pin.1);
        let pinned_higher = ReloadGuard::new(Vec::new(), vec![higher]).expect("fits");
        let allowed_higher = ReloadGuard::new(vec![higher], Vec::new()).expect("fits");
        let none = RevokedKeys::empty();
        for newer in [&pinned_higher, &allowed_higher] {
            assert!(!ReloadGuard::is_followed_by(
                Some(&held),
                Some(newer),
                &none,
                false,
                uncovered
            ));
        }
    }

    #[test]
    fn a_guard_that_drops_a_held_key_is_not_followed_and_one_with_no_held_guard_always_is() {
        let (allowed, pin) = (pair(1), pair(5));
        let held = ReloadGuard::new(vec![allowed], vec![pin]).expect("fits");
        let drops_the_pin = ReloadGuard::new(vec![allowed], Vec::new()).expect("fits");
        let none = RevokedKeys::empty();
        assert!(!ReloadGuard::is_followed_by(
            Some(&held),
            Some(&drops_the_pin),
            &none,
            false,
            uncovered
        ));
        assert!(ReloadGuard::is_followed_by(
            None,
            Some(&drops_the_pin),
            &none,
            true,
            uncovered
        ));
    }

    #[test]
    fn a_covered_pin_may_leave_at_the_same_version_and_from_a_replacement_guard() {
        let pin = pair(5);
        let held = held_with_pin(pin);
        let empty = ReloadGuard::new(Vec::new(), Vec::new()).expect("fits");
        let none = RevokedKeys::empty();
        let bytes = pin.1.serialize();
        let covers_the_pin = |key: &KeyBytes| *key == bytes;
        for same_version in [true, false] {
            assert!(ReloadGuard::is_followed_by(
                Some(&held),
                Some(&empty),
                &none,
                same_version,
                covers_the_pin
            ));
            assert!(!ReloadGuard::is_followed_by(
                Some(&held),
                Some(&empty),
                &none,
                same_version,
                uncovered
            ));
        }
    }
}
