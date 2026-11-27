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
//! | Reconcile, and every received list | **nothing** |
//!
//! # Who can make one
//!
//! `IntendedChange` is not public: nothing outside this crate can build or
//! name one. Outside it, an intended change exists only inside an
//! [`IntendedDeviceList`], and the one function that makes an
//! `IntendedDeviceList` is [`RecordSigner::device_list_with_intent`]: the
//! change is minted **by the signature** of the list it describes, in the
//! same call. Signing an own `DeviceList` is the gated act itself (the
//! reviewed signing sites, behind `clippy::disallowed_methods`), so
//! a path that only receives a list has no way to obtain an exemption, and an
//! exemption minted for one list cannot be applied to another:
//! [`ObservedTransition::observe_kept`] observes the very list the carrier
//! holds. The received path ([`ObservedTransition::observe_received`]) and the
//! join of an already verified list ([`ObservedTransition::observe_verified`])
//! take no intended change at all.
//!
//! The account creation baseline takes no intended change (it raises nothing
//! by construction), and the activation of a linked device builds its own
//! inside this crate ([`ObservedTransition::activation`]).
//!
//! [`ObservedTransition::observe_kept`]: super::transition::ObservedTransition::observe_kept
//! [`ObservedTransition::observe_received`]: super::transition::ObservedTransition::observe_received
//! [`ObservedTransition::observe_verified`]: super::transition::ObservedTransition::observe_verified
//! [`ObservedTransition::activation`]: super::transition::ObservedTransition::activation

use std::collections::BTreeMap;

use super::super::entry::KeyBytes;
use super::super::{DeviceSet, DeviceStatus, VerifiedDeviceList};
use crate::account::AccountId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::RecordSigner;

/// The keys a gated operation lists and the keys it revokes (module
/// documentation). Public data, private to this crate: it is minted only with
/// the signature of the list it belongs to, or by the activation constructor.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct IntendedChange {
    listed: BTreeMap<KeyBytes, DeviceAuthPublicKey>,
    revoked: BTreeMap<KeyBytes, DeviceAuthPublicKey>,
}

impl IntendedChange {
    /// No intended change: reconcile, and every list this device receives.
    #[must_use]
    pub(crate) const fn none() -> Self {
        Self {
            listed: BTreeMap::new(),
            revoked: BTreeMap::new(),
        }
    }

    /// This change, with `key` listed as well.
    #[must_use]
    pub(crate) fn listing(mut self, key: &DeviceAuthPublicKey) -> Self {
        self.listed.insert(key.serialize(), *key);
        self
    }

    /// This change, with `key` revoked as well.
    #[must_use]
    pub(crate) fn revoking(mut self, key: &DeviceAuthPublicKey) -> Self {
        self.revoked.insert(key.serialize(), *key);
        self
    }

    /// Whether the operation meant to list the key of `key_bytes`.
    pub(super) fn lists(&self, key_bytes: &KeyBytes) -> bool {
        self.listed.contains_key(key_bytes)
    }

    /// Whether the operation meant to revoke the key of `key_bytes`.
    pub(super) fn revokes(&self, key_bytes: &KeyBytes) -> bool {
        self.revoked.contains_key(key_bytes)
    }
}

/// What a gated operation asks the signer to record as its own change in the
/// list it signs (ADR 0027 section 2.3, table of the module documentation).
/// A request, not a witness: on its own it exempts nothing; only
/// [`RecordSigner::device_list_with_intent`] turns it into an intended change,
/// bound to the list it signs in the same call.
#[derive(Clone, Copy, Debug, Default)]
pub struct ListIntent<'keys> {
    /// The key the operation lists (linking step A9: the reply's permanent
    /// key), or `None`. The signed list must list it, not revoked.
    pub listed: Option<&'keys DeviceAuthPublicKey>,
    /// The keys the operation revokes: the failure rule of A9 (the offered
    /// keys whose linking did not settle), the revocation the user chose (each
    /// key the user confirmed, a standby device's own key included), or both
    /// in one list. The signed list must revoke each.
    /// Never the additions or revocations of a join that another device made:
    /// those must raise their notice (ADR 0027 card C2, reconcile).
    pub revoked: &'keys [DeviceAuthPublicKey],
}

/// A `DeviceList` this device has just signed for a gated operation, with the
/// change that operation intended (ADR 0027 section 2.3). Public data.
///
/// Only [`RecordSigner::device_list_with_intent`] makes one (private fields,
/// no other constructor, not `Clone`): the intended change cannot be taken
/// out, built by hand or moved to another list. The keep stores and publishes
/// [`Self::bytes`] and observes the list with
/// [`ObservedTransition::observe_kept`](super::transition::ObservedTransition::observe_kept).
#[derive(Debug)]
pub struct IntendedDeviceList {
    bytes: Vec<u8>,
    account_id: AccountId,
    version: u64,
    devices: DeviceSet,
    intended: IntendedChange,
}

impl IntendedDeviceList {
    /// The signed record: exactly the bytes to keep and to publish.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The signed record, by value, for the request that publishes it.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The version of the signed list.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The key the operation listed, if any. Read only: for the keep's own
    /// check that the operation it performs is the one the signer recorded.
    #[must_use]
    pub fn intended_listing(&self) -> Option<DeviceAuthPublicKey> {
        self.intended.listed.values().next().copied()
    }

    /// The keys the operation revoked, in ascending key order. Read only, as
    /// [`Self::intended_listing`].
    #[must_use]
    pub fn intended_revocations(&self) -> Vec<DeviceAuthPublicKey> {
        self.intended.revoked.values().copied().collect()
    }

    /// The account of the list.
    pub(super) const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The content of the signed list.
    pub(super) const fn devices(&self) -> &DeviceSet {
        &self.devices
    }

    /// The change the operation intended.
    pub(super) const fn intended(&self) -> &IntendedChange {
        &self.intended
    }
}

impl RecordSigner<'_> {
    /// Signs a `DeviceList` of `version` with `devices` and the extras carried
    /// from `replaces`, as [`RecordSigner::device_list`] does, and records
    /// `intent` as the change of the gated operation that signs it (ADR 0027
    /// section 2.3). This is
    /// the only maker of an intended change outside this crate: it is banned
    /// like [`RecordSigner::device_list`] in the crates that sign own lists,
    /// so each call is a reviewed signing site.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when an input of `replaces` is another
    /// account's list; [`RecordError::UnknownDevice`] if `devices` does not list
    /// `intent.listed` as not revoked, or does not revoke a key of
    /// `intent.revoked`: an operation cannot intend a change its own list
    /// does not make. Nothing is signed then. [`RecordError::Internal`] if a
    /// library refuses to sign.
    pub fn device_list_with_intent(
        &self,
        version: u64,
        devices: &DeviceSet,
        intent: &ListIntent<'_>,
        replaces: &[&VerifiedDeviceList],
    ) -> Result<IntendedDeviceList, RecordError> {
        let intended = checked_intent(devices, intent)?;
        let bytes = self.device_list(version, devices, replaces)?;
        Ok(IntendedDeviceList {
            bytes,
            account_id: *self.keys().account_id(),
            version,
            devices: devices.clone(),
            intended,
        })
    }
}

/// The intended change of `intent`, if `devices` makes it: the listed key is
/// listed and not revoked, and every revoked key is revoked.
fn checked_intent(
    devices: &DeviceSet,
    intent: &ListIntent<'_>,
) -> Result<IntendedChange, RecordError> {
    let mut intended = IntendedChange::none();
    if let Some(key) = intent.listed {
        match devices.status(key) {
            Some(DeviceStatus::Active(_) | DeviceStatus::Standby(_)) => {}
            Some(DeviceStatus::Revoked(_)) | None => return Err(RecordError::UnknownDevice),
        }
        intended = intended.listing(key);
    }
    for key in intent.revoked {
        if !matches!(devices.status(key), Some(DeviceStatus::Revoked(_))) {
            return Err(RecordError::UnknownDevice);
        }
        intended = intended.revoking(key);
    }
    Ok(intended)
}
