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
//! lists again) and [`keep`] the check of a kept list against the record.
//!
//! Nothing is stored or signed here: the profile (`pigeon-sdk`) loads the
//! record and the lists, builds the [`VerifiedJoin`], applies the verdict inside
//! the keep transaction and maps the refusals; the cap of the record is the store's.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{DeviceSet, DeviceStatus},
};

use super::VerifiedJoin;

/// The devices the next own list holds, and the keys it revokes for the failure
/// rule of A9. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextBase {
    devices: DeviceSet,
    revoked: Vec<DeviceAuthPublicKey>,
}

impl NextBase {
    /// The join with every offered key revoked: the devices the next list
    /// holds, for the decisions that compare it with a served list.
    #[must_use]
    pub const fn devices(&self) -> &DeviceSet {
        &self.devices
    }

    /// The offered keys whose tombstones the devices carry.
    #[must_use]
    pub fn revoked(&self) -> &[DeviceAuthPublicKey] {
        &self.revoked
    }
}

/// The base of the next own list: the devices of `join` with every key of
/// `offered` revoked, except `listing`, the key an earlier round of the
/// publication in progress listed and kept (`None` in its first round).
///
/// # Errors
/// [`RecordError::UnknownDevice`] when an offered key is in no list of the join
/// (local corruption: the record of offered keys is written with the list that
/// names the key).
pub fn next_base(
    join: &VerifiedJoin,
    offered: &[DeviceAuthPublicKey],
    listing: Option<&DeviceAuthPublicKey>,
) -> Result<NextBase, RecordError> {
    let revoked: Vec<DeviceAuthPublicKey> = offered
        .iter()
        .copied()
        .filter(|key| Some(key) != listing)
        .collect();
    let mut devices = join.devices().clone();
    for key in &revoked {
        devices.revoke(key)?;
    }
    Ok(NextBase { devices, revoked })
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
/// list that offers none). The checks run in this order: every earlier offered
/// key is revoked or is the one offered now, then the key offered now is
/// listed.
///
/// # Errors
/// [`OfferedRefusal::UnrevokedEarlierKey`] and
/// [`OfferedRefusal::OfferedKeyUnlisted`], in that order.
pub fn keep(
    before: &[DeviceAuthPublicKey],
    offering: Option<&DeviceAuthPublicKey>,
    devices: &DeviceSet,
) -> Result<OfferedChange, OfferedRefusal> {
    let revoked =
        |key: &DeviceAuthPublicKey| matches!(devices.status(key), Some(DeviceStatus::Revoked(_)));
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
