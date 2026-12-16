// SPDX-License-Identifier: AGPL-3.0-only
//! The revoked device keys of a contact: a set that only grows.
//!
//! The account's newest `DeviceList` may omit a revocation an older or forked
//! list published (ADR 0011 section 2.6, merge list, points 4, 6 and 6.1), so the contact
//! keeps each revoked `(device id, device key)` it learned beside the newest
//! list, as the `StoredRevocations` of `pigeon-crypto`. That type checks the
//! shape of the set (every key canonical, at most [`MAX_REVOKED_KEYS`] entries,
//! one entry per key, ascending key order, so one set has exactly one encoding)
//! and only this crate can make one from stored rows, through the store charter.
//! Why reading it back is trusted is the business of the caller (`pigeon-sdk`).

use std::collections::BTreeSet;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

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

/// Whether `newer` holds the key of every entry of `held` that `covered` does
/// not let go (a key the floor of the replacement revokes, row D22).
pub(super) fn is_kept_by(
    held: &[RevokedKey],
    newer: &[RevokedKey],
    covered: impl Fn(&DeviceAuthPublicKey) -> bool,
) -> bool {
    let kept: BTreeSet<[u8; KEY_LEN]> = newer.iter().map(|(_, key)| key.serialize()).collect();
    held.iter()
        .all(|(_, key)| kept.contains(&key.serialize()) || covered(key))
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::mothers::device_auth_public_key;

    use super::*;

    fn entry(id: u8) -> RevokedKey {
        (
            DeviceId::new(id).expect("valid id"),
            device_auth_public_key(),
        )
    }

    #[test]
    fn the_key_width_is_the_width_of_a_serialized_device_key() {
        assert_eq!(entry(1).1.serialize().len(), KEY_LEN);
    }

    #[test]
    fn a_set_is_kept_by_a_superset_and_not_by_a_set_that_drops_a_key() {
        let (first, second, third) = (entry(1), entry(2), entry(3));
        let small = [first, second];
        let larger = [first, second, third];
        let swapped = [first, third];
        let none = |_: &DeviceAuthPublicKey| false;
        assert!(is_kept_by(&small, &larger, none));
        assert!(is_kept_by(&small, &small, none));
        assert!(!is_kept_by(&larger, &small, none));
        assert!(!is_kept_by(&small, &swapped, none));
        assert!(is_kept_by(&[], &small, none));
    }

    #[test]
    fn a_dropped_key_is_let_go_only_when_it_is_covered() {
        let (first, second) = (entry(1), entry(2));
        let held = [first, second];
        let without_second = [first];
        let second_bytes = second.1.serialize();
        assert!(is_kept_by(&held, &without_second, |key| key.serialize()
            == second_bytes));
        assert!(!is_kept_by(&held, &without_second, |key| key.serialize()
            != second_bytes));
    }
}
