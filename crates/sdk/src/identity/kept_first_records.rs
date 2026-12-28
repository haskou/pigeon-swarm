// SPDX-License-Identifier: AGPL-3.0-only
//! The first records a profile keeps, read back whole and checked before one byte leaves (ADR
//! 0014 section 2.9.1). Both senders of a first publication, the first send and the resend, read
//! what they send from here, so the bytes sent are the bytes kept.
//!
//! [`KeptFirstRecords::load`] runs these checks in this order, none of which needs a node:
//! the device is not removed; the state of the profile is `Unconfirmed`; the node reached is the
//! node the batch is signed for; every kept message verifies for this account and device and the
//! profile holds the private half of every prekey in them. The seed is not opened, nothing is
//! signed and no private half is kept past the check.

use pigeon_core::registration::FIRST_VERSION;
use pigeon_crypto::{
    device_bundle::VerifiedDeviceBundle, identity_records::device_list::RemoteDevice,
    prekey_batch::VerifiedPrekeyBatch, prekeys::PrivatePrekeys,
};
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_store::error::{PrekeyError, StoreError};

use super::first_publication::addressed_peer_id;
use crate::{
    error::{SdkError, StoreCause, TransportError},
    node_address::check_addressed_peer,
    profile::{
        Profile,
        pending_publication::{PendingPublication, kept_publication_failure},
    },
};

/// The four messages of a first publication and the node they are signed for, as the profile
/// keeps them and after they verified.
pub(super) struct KeptFirstRecords {
    /// The account of the records (public).
    pub(super) account_id: [u8; 32],
    /// The `IdentityDoc` bytes as signed.
    pub(super) identity_doc: Vec<u8>,
    /// The `DeviceList` bytes as signed.
    pub(super) device_list: Vec<u8>,
    /// The signed bundle.
    pub(super) bundle: DeviceBundle,
    /// The signed batch.
    pub(super) batch: PrekeyBatch,
    /// The peer id of the node the batch is signed for.
    pub(super) node_peer_id: Vec<u8>,
}

impl KeptFirstRecords {
    /// Reads and checks the kept first records of `profile` for the node at `node_address`.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError::FirstRecordsNotKept`]
    /// unless the first publication is unconfirmed; [`SdkError::Transport`] when `node_address` is no node address or
    /// names another peer id than the node of the batch (a changed node id);
    /// [`SdkError::KeptFirstRecordsDoNotMatch`] for any kept record that does not match this
    /// profile; [`SdkError::Store`] when the profile cannot be read.
    pub(super) fn load(profile: &Profile, node_address: &str) -> Result<Self, SdkError> {
        Self::load_naming(profile, || addressed_peer_id(node_address))
    }

    /// As [`Self::load`] for a connection that is open already, whose proven peer id is
    /// `peer_id`; tests only (`publish_through`).
    #[cfg(test)]
    pub(super) fn load_for_peer(profile: &Profile, peer_id: &[u8]) -> Result<Self, SdkError> {
        Self::load_naming(profile, || Ok(peer_id.to_vec()))
    }

    /// The one body of the loads: `addressed` names the peer id of the node, and is asked after
    /// the state is checked.
    fn load_naming(
        profile: &Profile,
        addressed: impl FnOnce() -> Result<Vec<u8>, TransportError>,
    ) -> Result<Self, SdkError> {
        drop(profile.refuse_sending_when_removed()?);
        let pending = profile
            .unconfirmed_first_publication()
            .map_err(kept_publication_failure)?
            .ok_or(SdkError::FirstRecordsNotKept)?;
        check_addressed_peer(pending.node_peer_id(), &addressed()?)
            .map_err(TransportError::connect)?;
        Self::match_profile(profile, &pending)
    }

    /// The local match of the module documentation.
    fn match_profile(profile: &Profile, pending: &PendingPublication) -> Result<Self, SdkError> {
        let (bundle, batch) = pending.messages();
        let records = profile
            .kept_own_records()
            .map_err(own_records_failure)?
            .ok_or(SdkError::KeptFirstRecordsDoNotMatch)?;
        let (identity_doc, device_list) = records
            .records_to_hand_out()
            .map_err(|_| SdkError::KeptFirstRecordsDoNotMatch)?;
        let device = this_device_of_first_list(profile, &records)?;
        let first_version_only = records.identity_doc().version() == FIRST_VERSION
            && records.device_list().version() == FIRST_VERSION
            && bundle.version == FIRST_VERSION
            && batch.sequence == FIRST_VERSION;
        if !first_version_only {
            return Err(SdkError::KeptFirstRecordsDoNotMatch);
        }
        let keys = records.identity_doc_crypto().keys();
        VerifiedDeviceBundle::verify(bundle, keys, &device)
            .map_err(|_| SdkError::KeptFirstRecordsDoNotMatch)?;
        VerifiedPrekeyBatch::verify_signature(batch, pending.node_peer_id(), &device)
            .map_err(|_| SdkError::KeptFirstRecordsDoNotMatch)?;
        let held = held_private_prekeys(profile)?;
        if !holds_what_is_offered(&held, bundle, batch) {
            return Err(SdkError::KeptFirstRecordsDoNotMatch);
        }
        drop(held);
        Ok(Self {
            account_id: *keys.account_id().as_bytes(),
            identity_doc: identity_doc.to_vec(),
            device_list: device_list.to_vec(),
            bundle: bundle.clone(),
            batch: batch.clone(),
            node_peer_id: pending.node_peer_id().to_vec(),
        })
    }
}

/// This device as the kept list holds it: the list names exactly this device id with this
/// device key, active, and no tombstone, so it is the first list of the account.
fn this_device_of_first_list(
    profile: &Profile,
    records: &crate::profile::own_records::PublishedRecords,
) -> Result<RemoteDevice, SdkError> {
    let device_id = profile.crypto_device_id();
    let own_key = profile
        .signer()
        .public_key()
        .map_err(|_| SdkError::KeptFirstRecordsDoNotMatch)?;
    let devices = records.device_list_crypto().devices();
    if devices.active() != [(device_id, own_key)] || !devices.revoked().is_empty() {
        return Err(SdkError::KeptFirstRecordsDoNotMatch);
    }
    records
        .device_list_crypto()
        .active_device(device_id)
        .ok_or(SdkError::KeptFirstRecordsDoNotMatch)
}

/// The private prekeys the profile holds, opened. No set is a mismatch, as is a set that does
/// not open; a store failure stays a store failure.
fn held_private_prekeys(profile: &Profile) -> Result<PrivatePrekeys, SdkError> {
    profile
        .load_held_private_prekeys()
        .map_err(|error| match error {
            StoreError::Prekey(PrekeyError::PrivatePrekeysChanged) => {
                SdkError::KeptFirstRecordsDoNotMatch
            }
            other => SdkError::Store(StoreCause(other)),
        })
}

/// Whether the held set holds the static pair of `bundle` and, byte for byte, the public half
/// of every one-time prekey `batch` offers (an id alone is not enough).
fn holds_what_is_offered(
    held: &PrivatePrekeys,
    bundle: &DeviceBundle,
    batch: &PrekeyBatch,
) -> bool {
    let ids: Vec<u32> = batch.one_time_prekeys.iter().map(|key| key.id).collect();
    held.holds_current_static_bundle(bundle)
        && held
            .one_time_public_halves(&ids)
            .is_some_and(|halves| halves == batch.one_time_prekeys)
}

/// A kept record that does not verify is a mismatch; any other failure is the profile's own.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`SdkError` is an error enum, not a state: the named variant maps and every other one is passed on"
)]
fn own_records_failure(error: SdkError) -> SdkError {
    match error {
        SdkError::OwnRecordInvalid(_) => SdkError::KeptFirstRecordsDoNotMatch,
        other => other,
    }
}
