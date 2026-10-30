// SPDX-License-Identifier: AGPL-3.0-only
//! The intended change of a gated operation (ADR 0027 section 2.3): what an
//! operation the user performed on this device, behind the gate of spec §3.2,
//! meant to change in the `DeviceList`. That change, and nothing else, raises
//! no notice. There is no signer field in the list (alternative 5.1): this is
//! the only meaning of "made by this device".
//!
//! | Operation | Intended change |
//! |---|---|
//! | Account creation, first `DeviceList` | this device's own key, listed |
//! | Linking step A9 on the existing device | the permanent key of the reply, listed |
//! | Activation of the new device | its own permanent key, listed |
//! | The failure rule after an A9 that did not settle | the offered key, revoked |
//! | Revoking a device | each key the user chose, revoked |
//! | A standby device revoking its own key | its own key, revoked |
//! | Recovery from the seed, its listing, finish or give-up | the profile's own key, listed or revoked |
//! | Reconcile, and every received list | **nothing** ([`IntendedChange::none`]) |
//!
//! The intended changes of one operation combine
//! ([`IntendedChange::combined_with`]): the exempt change is their union.

use std::collections::BTreeSet;

use super::super::entry::KeyBytes;
use crate::device_auth::DeviceAuthPublicKey;

/// The keys a gated operation lists and the keys it revokes (module
/// documentation). Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct IntendedChange {
    listed: BTreeSet<KeyBytes>,
    revoked: BTreeSet<KeyBytes>,
}

impl IntendedChange {
    /// No intended change: reconcile, and every list this device receives.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// This change, with `key` listed as well.
    #[must_use]
    pub fn listing(mut self, key: &DeviceAuthPublicKey) -> Self {
        self.listed.insert(key.serialize());
        self
    }

    /// This change, with `key` revoked as well.
    #[must_use]
    pub fn revoking(mut self, key: &DeviceAuthPublicKey) -> Self {
        self.revoked.insert(key.serialize());
        self
    }

    /// The union of two intended changes of one operation (ADR 0027 section
    /// 2.3: for example a revocation the user chose together with the
    /// failure-rule tombstone of an offered key).
    #[must_use]
    pub fn combined_with(mut self, other: &Self) -> Self {
        self.listed.extend(other.listed.iter().copied());
        self.revoked.extend(other.revoked.iter().copied());
        self
    }

    /// Whether the operation meant to list the key of `key_bytes`.
    pub(super) fn lists(&self, key_bytes: &KeyBytes) -> bool {
        self.listed.contains(key_bytes)
    }

    /// Whether the operation meant to revoke the key of `key_bytes`.
    pub(super) fn revokes(&self, key_bytes: &KeyBytes) -> bool {
        self.revoked.contains(key_bytes)
    }
}
