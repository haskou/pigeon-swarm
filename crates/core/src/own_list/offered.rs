// SPDX-License-Identifier: AGPL-3.0-only
//! The verdicts of the offered keys: which keys the next own list revokes, and
//! what a kept list does with the record of offered keys (ADR 0025 section
//! 2.8.4, A9 "A9 when the publication fails"; ADR 0014 section 2.9; ADR 0027
//! section 2.3).
//!
//! A key that a list offered stays listed at every node that may hold those
//! bytes, and a join never drops an addition (ADR 0011 section 2.6, merge list,
//! point 3), only a tombstone does. [`next_base`] holds the base of the next
//! list (every offered key revoked, except the one the publication in progress
//! lists again), [`nothing_left_to_sign`] whether a served list leaves it
//! unsigned, and [`keep`] the check of a kept list against the record.
//!
//! A full list may drop a tombstone below its floor (ADR 0011 section 2.6,
//! point 7.2), so a key that a list does not hold is revoked by it when the
//! floor covers the `added_at` that another list gives the key: [`next_base`],
//! [`keep`] and the callers of [`revoked_by`] ask that one question of
//! [`DeviceSet::revokes`]. Where the other `added_at` comes from is the
//! caller's: the lists it saw, the list it kept, the observed set. A list this
//! device signed that dropped the key names it no more, so the caller reads
//! the `added_at` from what it held before.
//!
//! Nothing is stored or signed here: the profile (`pigeon-sdk`) loads the
//! record and the lists, builds the [`VerifiedJoin`], applies the verdict inside
//! the keep transaction and maps the refusals; the cap of the record is the store's.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, error::RecordError, identity_records::device_list::DeviceSet,
};

use super::{VerifiedJoin, VerifiedOwnList};

/// The devices the next own list holds, and the keys it revokes for the failure
/// rule of A9. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextBase {
    devices: DeviceSet,
    revoked: Vec<DeviceAuthPublicKey>,
    tombstones: Vec<DeviceAuthPublicKey>,
}

impl NextBase {
    /// The join with every offered key revoked: the devices the next list
    /// holds, for the decisions that compare it with a served list.
    #[must_use]
    pub const fn devices(&self) -> &DeviceSet {
        &self.devices
    }

    /// The offered keys the next list revokes, by a tombstone or by the floor
    /// of the join: the keys that stay recorded until this device keeps a list
    /// that revokes them.
    #[must_use]
    pub fn revoked(&self) -> &[DeviceAuthPublicKey] {
        &self.revoked
    }

    /// The offered keys the join holds, whose tombstones the signer adds: the
    /// keys of [`NextBase::revoked`] that the floor of the join did not drop.
    #[must_use]
    pub fn tombstones(&self) -> &[DeviceAuthPublicKey] {
        &self.tombstones
    }
}

/// Whether `devices` revoke `key`: by a tombstone, or by a floor that covers
/// the `added_at` the entry gives, or else the one `added_at_elsewhere` gives
/// (the lists the caller saw, the list it kept, the observed set), when
/// `devices` do not hold the key. A key that no list holds is revoked by none
/// (ADR 0011 section 2.6, point 7.2). The one rule of "a list revoked this key"
/// for the offered keys and for the target of a revocation.
#[must_use]
pub fn revoked_by(
    devices: &DeviceSet,
    key: &DeviceAuthPublicKey,
    added_at_elsewhere: impl Fn(&DeviceAuthPublicKey) -> Option<u64>,
) -> bool {
    devices
        .added_at(key)
        .or_else(|| added_at_elsewhere(key))
        .is_some_and(|added_at| devices.revokes(key, added_at))
}

/// The base of the next own list: the devices of `join` with every key of
/// `offered` revoked, except `listing`, the key an earlier round of the
/// publication in progress listed and kept (`None` in its first round). A key
/// the join does not hold is revoked already when its floor covers the
/// `added_at` that `added_at_elsewhere` gives it ([`revoked_by`]).
///
/// # Errors
/// [`RecordError::UnknownDevice`] when an offered key is in no list of the join
/// and no floor of the join revokes it (local corruption: the record of offered
/// keys is written with the list that names the key).
pub fn next_base(
    join: &VerifiedJoin,
    offered: &[DeviceAuthPublicKey],
    listing: Option<&DeviceAuthPublicKey>,
    added_at_elsewhere: impl Fn(&DeviceAuthPublicKey) -> Option<u64>,
) -> Result<NextBase, RecordError> {
    let revoked: Vec<DeviceAuthPublicKey> = offered
        .iter()
        .copied()
        .filter(|key| Some(key) != listing)
        .collect();
    let mut devices = join.devices().clone();
    let mut tombstones = Vec::new();
    for key in &revoked {
        if devices.added_at(key).is_some() {
            devices.revoke(key)?;
            tombstones.push(*key);
        } else if !revoked_by(&devices, key, &added_at_elsewhere) {
            return Err(RecordError::UnknownDevice);
        }
    }
    Ok(NextBase {
        devices,
        revoked,
        tombstones,
    })
}

/// Whether the gated reconcile has nothing to sign: no key is recorded, the
/// served list holds the devices of `base`, and the list this device kept is
/// served, or no newer than the served one.
///
/// A kept list that is newer than the served one, or has its version and other
/// bytes, is one no node serves, and a new device refuses a served list older
/// than the one it was given or a different list of its version (ADR 0025
/// section 9.9, "The A9 failure rule"). `kept` is `None` when no list is kept.
#[must_use]
pub fn nothing_left_to_sign(
    base: &NextBase,
    kept: Option<&VerifiedOwnList>,
    served: &VerifiedOwnList,
) -> bool {
    base.revoked().is_empty()
        && base.devices() == served.devices()
        && kept
            .is_none_or(|kept| kept.version() < served.version() || kept.bytes() == served.bytes())
}

/// Why a kept list is refused against the record of offered keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferedRefusal {
    /// The list leaves an earlier offered key unrevoked, and that key is not
    /// the one offered now: a join never drops an addition, so the next list
    /// must carry the tombstone of every earlier offered key (A9).
    UnrevokedEarlierKey,
    /// The key offered now is in no entry of the list.
    OfferedKeyUnlisted,
}

/// What a kept list does with the record of offered keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedChange {
    add: Option<DeviceAuthPublicKey>,
    settled: Vec<DeviceAuthPublicKey>,
}

impl OfferedChange {
    /// The key to add to the record: the one offered now, if any.
    #[must_use]
    pub const fn add(&self) -> Option<&DeviceAuthPublicKey> {
        self.add.as_ref()
    }

    /// The keys the list revokes, among the record and the key added: the
    /// record drops them (a kept list that revokes a key settles it).
    #[must_use]
    pub fn settled(&self) -> &[DeviceAuthPublicKey] {
        &self.settled
    }
}

/// The verdict on a kept list whose devices are `devices`, against the record
/// `before` of offered keys and the key `offering` it offers now (`None` for a
/// list that offers none). `added_at_elsewhere` gives a key the `added_at` that
/// a floor of `devices` is compared with ([`revoked_by`]). The checks run in
/// this order: every earlier offered key is revoked or is the one offered now,
/// then the key offered now is listed.
///
/// # Errors
/// [`OfferedRefusal::UnrevokedEarlierKey`] and
/// [`OfferedRefusal::OfferedKeyUnlisted`], in that order.
pub fn keep(
    before: &[DeviceAuthPublicKey],
    offering: Option<&DeviceAuthPublicKey>,
    devices: &DeviceSet,
    added_at_elsewhere: impl Fn(&DeviceAuthPublicKey) -> Option<u64>,
) -> Result<OfferedChange, OfferedRefusal> {
    let revoked = |key: &DeviceAuthPublicKey| revoked_by(devices, key, &added_at_elsewhere);
    let unrevoked_earlier = before
        .iter()
        .any(|key| Some(key) != offering && !revoked(key));
    if unrevoked_earlier {
        return Err(OfferedRefusal::UnrevokedEarlierKey);
    }
    if offering.is_some_and(|key| devices.status(key).is_none()) {
        return Err(OfferedRefusal::OfferedKeyUnlisted);
    }
    let settled = before
        .iter()
        .chain(offering)
        .filter(|key| revoked(key))
        .copied()
        .collect();
    Ok(OfferedChange {
        add: offering.copied(),
        settled,
    })
}

#[cfg(test)]
mod tests;
