// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of the own account's devices: one row per device key that the held own `DeviceList` or
//! the observed set shows, with its state (spec section 3.2, "Revoking a device"; spec section
//! 3.13.8).
//!
//! The rows are the one place that says what a device key is for the account: `Active` (listed, not
//! revoked, holds its id), `Standby` (listed, not revoked, a larger key holds its id), `Revoked`
//! (revoked in the held list or in the observed set, which includes a key only the observed set
//! holds as revoked) and `Removed` (the same as `Revoked`, for this device's own key). A front end
//! derives no state of its own.
//!
//! The held list is the one source of an active key: the observed set only denies (ADR 0027 section
//! 2.1), so a key that only the observed set lists as not revoked has no row, and a key that only
//! it holds as revoked is `Revoked`. "Revoked" is one predicate: a tombstone of the held list or
//! [`ObservedSet::revokes`], a revoked entry of the observed set or its floor over the `added_at`
//! of the held list that names the key (ADR 0011 point 7.2): a key that a full list dropped below
//! its floor is `Revoked` while the held list still lists it.
//!
//! A row also carries the name the user gave the device (`profile::own_device_local_name`), which
//! says nothing about its state.

#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::collections::BTreeMap;

use pigeon_core::own_list::standing::{OwnKeyStanding, refuse_signing};
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, observation::observed_set::ObservedSet,
};
use pigeon_store::local_names::LocalName;

use crate::{
    error::SdkError,
    identifiers::{DeviceAuthPublicKey, DeviceFingerprint, DeviceId},
    profile::Profile,
};

/// What one device key of the account is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the four standings of a device in its list (active, standby, revoked, removed), fixed by the device-list format"
)]
pub enum OwnDeviceState {
    /// Listed, not revoked, and the key that holds its id.
    Active,
    /// Listed and not revoked, but a larger key holds its id.
    Standby,
    /// Revoked, for a key other than this device's own.
    Revoked,
    /// Revoked, for this device's own key.
    Removed,
}

impl std::fmt::Display for OwnDeviceState {
    /// The one word of the state a front end shows: `active`, `standby`,
    /// `revoked` or `removed`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Active => "active",
            Self::Standby => "standby",
            Self::Revoked => "revoked",
            Self::Removed => "removed",
        })
    }
}

/// One device key of the account: its id, the key, its state, whether it is
/// this device's own key, and the name the user gave it. That name is private
/// to the user, so the row has no `Debug`, `Display` or `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnDeviceRow {
    device_id: DeviceId,
    key: DeviceAuthPublicKey,
    state: OwnDeviceState,
    this_device: bool,
    local_name: Option<LocalName>,
}

impl OwnDeviceRow {
    /// The device id the key holds, or held while it was live.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The device key of the row. A caller passes it on (to a revocation) and
    /// shows no form of it but [`OwnDeviceRow::fingerprint`].
    #[must_use]
    pub const fn key(&self) -> &DeviceAuthPublicKey {
        &self.key
    }

    /// What the key is.
    #[must_use]
    pub const fn state(&self) -> OwnDeviceState {
        self.state
    }

    /// Whether the key is this profile's own key (key equality, never the id).
    #[must_use]
    pub const fn is_this_device(&self) -> bool {
        self.this_device
    }

    /// The name the user gave this device, which only this profile keeps, or
    /// `None` when he gave none
    /// ([`Handle::set_own_device_local_name`](crate::Handle::set_own_device_local_name)).
    /// It belongs to the key, whatever its state is, and it is no proof of
    /// which device holds the key: a front end shows
    /// [`OwnDeviceRow::fingerprint`] too where the user decides about one. A
    /// name that no longer reads back gives `None` and hides no row.
    #[must_use]
    pub fn local_name(&self) -> Option<&str> {
        self.local_name.as_ref().map(LocalName::as_str)
    }

    /// The row with the name `local_name`.
    #[must_use]
    pub(crate) fn named(self, local_name: Option<LocalName>) -> Self {
        Self { local_name, ..self }
    }

    /// The one display form of the key (spec section 3.13.8).
    #[must_use]
    pub fn fingerprint(&self) -> DeviceFingerprint {
        DeviceFingerprint::of(&self.key)
    }

    /// [`rows_from`] for the tests of a front end, which show every state.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn rows_for_test(
        held: &DeviceSet,
        observed: &ObservedSet,
        own_key: &DeviceAuthPublicKey,
    ) -> Vec<Self> {
        rows_from(held, observed, own_key)
    }
}

/// The rows of the keys `held` (the held own list, the join of the lists this
/// profile kept) and `observed` show, in ascending key order, with the state of
/// each: a pure function of the three values, with no read and no network.
/// `own_key` is the key of this device.
#[must_use]
pub(crate) fn rows_from(
    held: &DeviceSet,
    observed: &ObservedSet,
    own_key: &DeviceAuthPublicKey,
) -> Vec<OwnDeviceRow> {
    let mut rows: BTreeMap<[u8; 33], OwnDeviceRow> = BTreeMap::new();
    for (key, status) in held.statuses() {
        let (device_id, live_state) = match status {
            DeviceStatus::Active(device_id) => (device_id, OwnDeviceState::Active),
            DeviceStatus::Standby(device_id) => (device_id, OwnDeviceState::Standby),
            DeviceStatus::Revoked(device_id) => (device_id, OwnDeviceState::Revoked),
        };
        let added_at = held.added_at(&key).unwrap_or(u64::MAX);
        let state = if observed.revokes(&key, added_at) {
            OwnDeviceState::Revoked
        } else {
            live_state
        };
        rows.insert(
            key.serialize(),
            row_of(
                DeviceId::from_crypto(device_id),
                DeviceAuthPublicKey::from_crypto(key),
                state,
                own_key,
            ),
        );
    }
    for key in observed.revoked_keys() {
        if let Some((device_id, _)) = observed.status(&key) {
            rows.entry(key.serialize()).or_insert_with(|| {
                row_of(
                    DeviceId::from_crypto(device_id),
                    DeviceAuthPublicKey::from_crypto(key),
                    OwnDeviceState::Revoked,
                    own_key,
                )
            });
        }
    }
    rows.into_values().collect()
}

/// One row; the own key's revoked state is `Removed`, and the mark is key
/// equality.
fn row_of(
    device_id: DeviceId,
    key: DeviceAuthPublicKey,
    state: OwnDeviceState,
    own_key: &DeviceAuthPublicKey,
) -> OwnDeviceRow {
    let this_device = key == *own_key;
    let state = if this_device && state == OwnDeviceState::Revoked {
        OwnDeviceState::Removed
    } else {
        state
    };
    OwnDeviceRow {
        device_id,
        key,
        state,
        this_device,
        local_name: None,
    }
}

/// Refuses what this device may not sign for the account, from the state of its
/// own row in `rows`: the one rule of the SDK ([`SdkError::OwnKeyStandby`],
/// [`SdkError::OwnDeviceRemoved`]; ADR 0011 section 2.6, merge list, point 4;
/// ADR 0027 section 2.4), for a front end that checks it before it asks for a
/// password or shows a command. A standby device signs only the revocation of
/// its own key, a removed one signs nothing, an active one signs, and so does a
/// device whose key no row holds yet (a profile before its first list; the
/// standing `Unlisted` of the signing entries).
///
/// `revoking` is the key of the device the caller revokes, `None` for a
/// signature that revokes no device of its own choice (publishing the kept
/// list). The own key is found by the mark of the row ([`OwnDeviceRow::is_this_device`]),
/// and the revocation is the own one by key equality: a device id never
/// decides, so the active key that another device holds under this device's id
/// is another key and is refused on a standby device. A row in the state
/// `Revoked` is never this device's own (that is `Removed`); it reads as
/// removed, the refusing side.
///
/// # Errors
/// [`SdkError::OwnKeyStandby`] and [`SdkError::OwnDeviceRemoved`].
pub fn refuse_signing_unless_allowed(
    rows: &[OwnDeviceRow],
    revoking: Option<&DeviceAuthPublicKey>,
) -> Result<(), SdkError> {
    let own = rows.iter().find(|row| row.is_this_device());
    let standing = own.map_or(OwnKeyStanding::Unlisted, |own| match own.state() {
        OwnDeviceState::Active => OwnKeyStanding::Active,
        OwnDeviceState::Standby => OwnKeyStanding::Standby,
        OwnDeviceState::Revoked | OwnDeviceState::Removed => OwnKeyStanding::Removed,
    });
    let revoking_own_key = own
        .zip(revoking)
        .is_some_and(|(own, revoking)| own.key() == revoking);
    Ok(refuse_signing(standing, revoking_own_key)?)
}

impl Profile {
    /// The rows of the devices of the own account, from the held own list and
    /// the observed set of this profile, each with the name the user gave the
    /// device: nothing is read from the network. Empty while the profile holds
    /// no own list.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] for a stored record that no longer
    /// verifies; [`SdkError::Store`] for a stored record the store cannot read.
    /// A malformed name is no error: its row has none. A name row that fails its
    /// record tag is [`SdkError::Store`] for the whole read.
    pub fn own_device_rows(&self) -> Result<Vec<OwnDeviceRow>, SdkError> {
        self.with_local_names(self.unnamed_own_device_rows()?)
    }

    /// [`Profile::own_device_rows`] with no name read.
    ///
    /// # Errors
    /// As [`Profile::own_device_rows`].
    pub(crate) fn unnamed_own_device_rows(&self) -> Result<Vec<OwnDeviceRow>, SdkError> {
        let Some(kept) = self.published_records_crypto(self.account_id())? else {
            return Ok(Vec::new());
        };
        let observed = self.observed_device_set(self.account_id())?;
        let own_key = self.signer().public_key()?;
        Ok(rows_from(
            kept.device_list_crypto().devices(),
            &observed,
            &DeviceAuthPublicKey::from_crypto(own_key),
        ))
    }
}

#[cfg(test)]
mod tests;
