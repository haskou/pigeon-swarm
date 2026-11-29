// SPDX-License-Identifier: AGPL-3.0-only
//! The revoked device keys of a contact: a set that only grows.
//!
//! The account's newest `DeviceList` may omit a revocation an older or forked
//! list published (ADR 0011 section 2.6, merge list, points 4, 6 and 6.1), so the contact
//! keeps each revoked `(device id, device key)` it learned beside the newest
//! list. The store checks the shape only: every key canonical, at most
//! [`MAX_REVOKED_KEYS`] entries, one entry per key, ascending key order (so
//! one set has exactly one encoding). Who may write the set, and why reading
//! it back is trusted, is the business of the caller (`pigeon-sdk`).

use std::collections::BTreeSet;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

use crate::error::{ContactError, StoreError};

/// The most revoked keys one contact keeps: 1024, the same value as
/// `pigeon_proto::identity_records::MAX_DEVICE_ENTRIES`, the cap of the
/// tombstones a `DeviceList` carries (ADR 0011 section 2.6; a compile-time
/// assertion beside the reload guard pins it to that constant). A verified list
/// never has more entries, so the set of a verified contact never passes it; a
/// set that does is refused, never trimmed, because dropping a key would forget
/// a revocation.
pub const MAX_REVOKED_KEYS: usize = 1024;

/// Width of a serialized device public key: `0x05` and the 32-byte `u`
/// coordinate (`DeviceAuthPublicKey::serialize`; a test pins the width).
pub(super) const KEY_LEN: usize = 33;

/// One revoked device: the id it had and its key. Public data.
pub type RevokedKey = (DeviceId, DeviceAuthPublicKey);

/// The set, in strictly ascending order of the serialized key.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct RevokedKeys(Vec<RevokedKey>);

impl RevokedKeys {
    /// The empty set.
    pub(super) const fn empty() -> Self {
        Self(Vec::new())
    }

    /// The set of `entries`, in any order.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactRevokedKeysFull`] for more than
    /// [`MAX_REVOKED_KEYS`] entries; [`ContactError::ContactMalformed`] when two
    /// entries hold the same key (the id of the key would be ambiguous).
    pub(super) fn new(mut entries: Vec<RevokedKey>) -> Result<Self, StoreError> {
        if entries.len() > MAX_REVOKED_KEYS {
            return Err(StoreError::Contact(ContactError::ContactRevokedKeysFull));
        }
        entries.sort_by_key(|(_, key)| key.serialize());
        Self::from_ascending(entries)
    }

    /// The set of `entries` that are already in strictly ascending key order
    /// (the stored form).
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when the order is not strictly
    /// ascending (a repeated key or a different order) or the count passes
    /// [`MAX_REVOKED_KEYS`].
    pub(super) fn from_ascending(entries: Vec<RevokedKey>) -> Result<Self, StoreError> {
        let ascending = entries
            .windows(2)
            .all(|pair| pair[0].1.serialize() < pair[1].1.serialize());
        if ascending && entries.len() <= MAX_REVOKED_KEYS {
            Ok(Self(entries))
        } else {
            Err(StoreError::Contact(ContactError::ContactMalformed))
        }
    }

    /// The entries, in ascending key order.
    pub(super) fn as_slice(&self) -> &[RevokedKey] {
        &self.0
    }

    /// Whether `newer` holds the key of every entry of `self` that `covered`
    /// does not let go (a key the floor of the replacement revokes, row D22).
    pub(super) fn is_kept_by(
        &self,
        newer: &Self,
        covered: impl Fn(&[u8; KEY_LEN]) -> bool,
    ) -> bool {
        let kept: BTreeSet<[u8; KEY_LEN]> =
            newer.0.iter().map(|(_, key)| key.serialize()).collect();
        self.0.iter().all(|(_, key)| {
            let bytes = key.serialize();
            kept.contains(&bytes) || covered(&bytes)
        })
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::device_auth::DeviceAuthKey;

    use super::*;

    fn entry(id: u8) -> RevokedKey {
        (
            DeviceId::new(id).expect("valid id"),
            DeviceAuthKey::generate_for_tests()
                .expect("key")
                .public_key()
                .expect("public"),
        )
    }

    #[test]
    fn the_key_width_is_the_width_of_a_serialized_device_key() {
        assert_eq!(entry(1).1.serialize().len(), KEY_LEN);
    }

    #[test]
    fn a_set_is_ordered_by_key_whatever_the_order_given() {
        let entries: Vec<RevokedKey> = (1..=6).map(entry).collect();
        let set = RevokedKeys::new(entries.clone()).expect("within the cap");
        let mut expected = entries;
        expected.sort_by_key(|(_, key)| key.serialize());
        assert_eq!(set.as_slice(), expected.as_slice());
    }

    #[test]
    fn a_repeated_key_is_refused() {
        let first = entry(1);
        let repeated = (DeviceId::new(2).expect("valid id"), first.1);
        assert_eq!(
            RevokedKeys::new(vec![first, repeated]).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
    }

    #[test]
    fn more_keys_than_the_cap_are_refused_and_the_cap_itself_is_accepted() {
        let at_cap: Vec<RevokedKey> = (0..MAX_REVOKED_KEYS).map(|_| entry(1)).collect();
        let mut over = at_cap.clone();
        over.push(entry(1));
        assert!(RevokedKeys::new(at_cap).is_ok());
        assert_eq!(
            RevokedKeys::new(over).err(),
            Some(StoreError::Contact(ContactError::ContactRevokedKeysFull))
        );
    }

    #[test]
    fn a_set_that_is_not_ascending_is_not_the_stored_form() {
        let set = RevokedKeys::new(vec![entry(1), entry(2)]).expect("two keys");
        let mut reversed = set.as_slice().to_vec();
        reversed.reverse();
        assert_eq!(
            RevokedKeys::from_ascending(reversed).err(),
            Some(StoreError::Contact(ContactError::ContactMalformed))
        );
    }

    #[test]
    fn a_set_is_kept_by_a_superset_and_not_by_a_set_that_drops_a_key() {
        let (first, second, third) = (entry(1), entry(2), entry(3));
        let small = RevokedKeys::new(vec![first, second]).expect("two keys");
        let larger = RevokedKeys::new(vec![first, second, third]).expect("three keys");
        let swapped = RevokedKeys::new(vec![first, third]).expect("two keys");
        let none = |_: &[u8; KEY_LEN]| false;
        assert!(small.is_kept_by(&larger, none));
        assert!(small.is_kept_by(&small, none));
        assert!(!larger.is_kept_by(&small, none));
        assert!(!small.is_kept_by(&swapped, none));
        assert!(RevokedKeys::empty().is_kept_by(&small, none));
    }

    #[test]
    fn a_dropped_key_is_let_go_only_when_it_is_covered() {
        let (first, second) = (entry(1), entry(2));
        let held = RevokedKeys::new(vec![first, second]).expect("two keys");
        let without_second = RevokedKeys::new(vec![first]).expect("one key");
        let second_bytes = second.1.serialize();
        assert!(held.is_kept_by(&without_second, |key| *key == second_bytes));
        assert!(!held.is_kept_by(&without_second, |key| *key != second_bytes));
    }
}
