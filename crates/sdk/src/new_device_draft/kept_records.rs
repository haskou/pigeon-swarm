// SPDX-License-Identifier: AGPL-3.0-only
//! The own records a linked device keeps from its activation (spec section
//! 3.8.10, "Success is activation"; ADR 0025 section 2.8.5): the
//! `IdentityDoc` of the provisioning frame and the `DeviceList` that listed the
//! device, both exactly as they were received and served.
//!
//! **Why.** Every send of a device carries the sender's own signed records
//! (the first message, the grant-only message), and a device never signs a
//! record of its account again for a version somebody else signed
//! (`profile::own_records`). A device that was linked holds the records the
//! linking verified, so it keeps those bytes: no signature is made, nothing is
//! fetched, and the first send of the linked device needs no node lookup for
//! its own records. Without them `Profile::published_records` is `None` and
//! every send stops with `SdkError::OwnRecordsNotPublished`.
//!
//! **Verified before they are written.** [`verify`] runs before the activation
//! reads or writes anything, by the rules that
//! `Profile::published_records` applies when it reads the records back: the
//! `IdentityDoc` must verify for the account of the seed, the `DeviceList` must
//! verify under that document's keys (`VerifiedOwnList`, the form the readers
//! of the records use), and the list the bytes verify to must be the list the
//! wait verified and the activation observes (`LinkedFacts::activation_list`,
//! which carries the version that listed the device) and list the key of the
//! draft as active at the device id of the linking. So the bytes kept are the
//! bytes of the list that was observed, never another list of the same version.
//! The versions stored are the verified ones, never numbers the caller passed. [`store`] then writes them in the staging database, after the
//! baseline of the observed set and with the observation of the activation
//! list as its proof, so the staging database stays the unit of atomicity.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        device_list::{VerifiedDeviceList, observation::transition::ObservedTransition},
        identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_store::{
    contacts::SignedRecord,
    database::Database,
    error::{OwnDeviceError, OwnRecordError, StoreError},
    own_records::{self, Observed, OwnRecords},
};

use super::activate::{ActivationError, LinkedFacts};

/// Verifies the records of `facts` as the own records of the account
/// `account_id` and returns them in the form the store keeps.
///
/// # Errors
///
/// [`ActivationError::OwnRecordsInvalid`] when the `IdentityDoc` does not
/// verify for the account or the `DeviceList` does not verify under its keys;
/// [`ActivationError::NotListed`] when the list the bytes verify to is not
/// `facts.activation_list` (another version or other entries) or does not list
/// `facts.offered_key` as active at `facts.device_id`;
/// [`ActivationError::Step`] when a record is too long for the store.
pub(super) fn verify(
    account_id: &AccountId,
    facts: &LinkedFacts<'_>,
) -> Result<OwnRecords, ActivationError> {
    let identity_doc =
        VerifiedIdentityDoc::verify(facts.identity_doc_bytes, account_id, None, None)
            .map_err(ActivationError::OwnRecordsInvalid)?;
    let device_list =
        VerifiedOwnList::verify(facts.activation_list_bytes.to_vec(), identity_doc.keys())
            .map_err(ActivationError::OwnRecordsInvalid)?;
    if !is_the_listing_of(device_list.list(), facts) {
        return Err(ActivationError::NotListed);
    }
    Ok(OwnRecords::new(
        signed(identity_doc.version(), facts.identity_doc_bytes)?,
        signed(device_list.version(), facts.activation_list_bytes)?,
    ))
}

/// Whether `list`, verified from the bytes to keep, is the list that listed the
/// device and that the activation observes (`facts.activation_list`, which
/// subsumes its version), and lists the key of the draft as the active holder
/// of the device id. Two halves, each with its own test and its own hand row.
fn is_the_listing_of(list: &VerifiedDeviceList, facts: &LinkedFacts<'_>) -> bool {
    let holder: Option<DeviceAuthPublicKey> = list
        .active_device(facts.device_id)
        .map(|device| *device.key());
    list == facts.activation_list && holder == Some(facts.offered_key)
}

/// A record of the store, with the version that was verified in its bytes.
fn signed(version: u64, bytes: &[u8]) -> Result<SignedRecord, ActivationError> {
    SignedRecord::new(version, bytes.to_vec()).map_err(|_| {
        ActivationError::Step(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
    })
}

/// Stores `records` as the own records of the profile in the staging database,
/// as the first write of them. The observation of the activation list (the
/// baseline of ADR 0027 section 2.6, which the caller wrote first) is the proof
/// the store asks for: the write is refused unless the observed set and the
/// anchor in the database are the ones that `lists` give.
///
/// # Errors
///
/// [`OwnDeviceError::ObservedSetMalformed`] when `lists` make no baseline for
/// `own_key`; the errors of `own_records::replace`.
pub(super) fn store(
    database: &Database,
    records: &OwnRecords,
    lists: (&VerifiedDeviceList, &VerifiedDeviceList),
    own_key: &DeviceAuthPublicKey,
) -> Result<(), StoreError> {
    let (provisioning, activation) = lists;
    let observation = ObservedTransition::activation(provisioning, activation, own_key)
        .map_err(|_| StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))?;
    own_records::replace(database, None, records, Observed::List(&observation))
}
