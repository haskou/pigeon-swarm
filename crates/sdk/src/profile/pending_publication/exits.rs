// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a resend that a node answers `STALE`: the device signs its
//! kept public content again above the floor the node reports (ADR 0014
//! sections 2.6 rule (b) and 2.9; spec section 1, decision row "Re-sign window
//! and publication exits").
//!
//! # When it applies
//!
//! A device that stopped after it signed its bundle and its batch sends the same
//! bytes again, which the node answers as applied. After a purge (the key was
//! active, then standby while a larger key held the id, then active again) the
//! node keeps only the floor, so the same bytes are at the floor and the answer
//! is `STALE`. Every other refusal of a resend still signs nothing and keeps the
//! record and the profile. [`send_publication`](super::send_publication) calls
//! [`resign`] on a `STALE` answer, so the linking tail, `activate`, `finish` and
//! `resume` all have this one decision and no second copy.
//!
//! # The decision
//!
//! - **The window.** `reported` is a hint from a node, not a value to adopt. The
//!   device signs at `max(own, reported) + 1` only when `reported <= own + 1 024`
//!   ([`RESIGN_WINDOW`]), where `own` is the highest number it signed
//!   ([`SignedFloor`]). Above the window, with no number reported, or when the
//!   successor does not exist, the answer is a node fault
//!   ([`ProfileError::PublicationNodeFault`], with its [`NodeFaultCause`]):
//!   nothing is signed or written. Only the floor beyond the window opens the
//!   exit of a stuck publication (`recovery::finish::stuck`).
//! - **One round per message.** A `STALE` answer to the bytes this module signed
//!   is the same node fault; the counter stays at the value it was raised to
//!   before the send.
//! - **The bundle** is signed again from its kept public content, verified in
//!   this call under the keys of the account and the active device of a list
//!   that was verified in this call. Nothing is read from the profile's own
//!   key but the key that signs.
//! - **The batch is always fresh.** New one-time keys with new ids, never the
//!   kept public keys: some of them may have been served before the purge, and
//!   publishing them again could hand one key to two senders (2.6 rules 1 and
//!   4). A re-signed bundle also replaces the batch, since the kept batch is at
//!   the node's floor for the same reason. The count is the kept count, or the
//!   room under the cap of held private keys when that is smaller; no room is a
//!   batch of no keys, which is valid (2.6 rule 5). The private keys of the
//!   replaced batch stay held.
//! - **One transaction.** The new record, the raised counter and the sealed set
//!   with the added private keys are written together or not at all, and the
//!   request leaves only after the commit.

use pigeon_core::error::CoreError;
use pigeon_crypto::{
    device_bundle::{VerifiedDeviceBundle, sign_device_bundle},
    error::DirectoryError,
    identity_records::{
        AccountKeys,
        device_list::{RemoteDevice, VerifiedDeviceList},
    },
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::MAX_HELD_ONE_TIME_PREKEYS,
};
use pigeon_net::directory::ErrorCode;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_store::{error::StoreError, private_prekeys};

use super::{
    PendingPublication, PublicationState, RECORD_NAME,
    signed_floor::{SignedFloor, StoredFloor},
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    port::DirectoryNode,
    profile::{NodeFaultCause, Profile, ProfileError},
};

/// How far above the highest number the device signed a node may report and
/// still be believed (spec section 1, decision row "Re-sign window and
/// publication exits": 1 024 above own).
pub(crate) const RESIGN_WINDOW: u64 = 1_024;

/// The list a node serves does not list this device's key as the active holder
/// of its id, so nothing is signed. Each path maps it to its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeviceNotListed;

/// Which message a node answered `STALE`, with the floor it reported (`None`
/// when the answer carried none, which only a faulty node gives).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stale {
    /// The bundle was answered `STALE`.
    Bundle(Option<u64>),
    /// The batch was answered `STALE`.
    Batch(Option<u64>),
}

/// The floor a `STALE` answer reported, `None` when the answer carried none
/// (which only a faulty node gives, since the wire requires one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Reported(pub(super) Option<u64>);

/// The floor `error` reports, if it is a `STALE` answer; `None` for any other
/// failure.
pub(super) const fn stale_floor(error: &TransportError) -> Option<Reported> {
    match error {
        TransportError::DirectoryRefused {
            code: ErrorCode::Stale,
            current,
        } => Some(Reported(*current)),
        _ => None,
    }
}

/// The number above `highest`, or `None` when there is none to sign: the
/// largest `u64` is never signed (ADR 0014 section 2.9, no successor).
pub(super) const fn successor(highest: u64) -> Option<u64> {
    match highest.checked_add(1) {
        Some(next) if next != u64::MAX => Some(next),
        _ => None,
    }
}

/// The number to sign after a node reported `reported` with `own` the highest
/// signed: `max(own, reported) + 1`, only when `reported <= own + 1 024`.
///
/// The cause of a refusal is set here, where it arises, never rebuilt later.
pub(super) fn after_stale(own: u64, reported: Option<u64>) -> Result<u64, NodeFaultCause> {
    let reported = reported.ok_or(NodeFaultCause::NoCurrentReported)?;
    let window_end = own
        .checked_add(RESIGN_WINDOW)
        .ok_or(NodeFaultCause::NoSuccessor)?;
    if reported > window_end {
        return Err(NodeFaultCause::BeyondWindow);
    }
    successor(own.max(reported)).ok_or(NodeFaultCause::NoSuccessor)
}

/// Reads a failed second send: a `STALE` answer to bytes this module signed is
/// a node fault, any other failure is the request's own.
pub(super) fn after_resign<E>(error: TransportError, kept: &PendingPublication) -> E
where
    E: From<SdkError> + From<ProfileError>,
{
    if stale_floor(&error).is_some() {
        node_fault(kept, NodeFaultCause::StaleAfterResign).into()
    } else {
        SdkError::from(error).into()
    }
}

fn node_fault(kept: &PendingPublication, cause: NodeFaultCause) -> ProfileError {
    ProfileError::PublicationNodeFault {
        node_address: kept.node_address().to_owned(),
        cause,
    }
}

/// The error of a lost compare-and-swap of a publication write
/// ([`StoreError::PrivatePrekeysChanged`] stands for each of them inside the
/// transaction) as the profile's typed error; any other store error is kept.
pub(super) fn publication_changed(error: StoreError) -> ProfileError {
    match error {
        StoreError::PrivatePrekeysChanged => ProfileError::PublicationChanged,
        other => other.into(),
    }
}

fn directory_error(error: DirectoryError) -> SdkError {
    SdkError::Core(CoreError::Directory(error))
}

/// The numbers a re-sign signs.
struct Numbers {
    /// The new bundle version, or `None` when the bundle is kept.
    bundle_version: Option<u64>,
    /// The sequence of the new batch.
    batch_sequence: u64,
}

/// Decides the numbers of a re-sign from the floor of the device and the
/// answer, or the node fault, with its cause, when there is none to sign.
fn decide(
    own: SignedFloor,
    stale: Stale,
    kept: &PendingPublication,
) -> Result<Numbers, ProfileError> {
    let numbers = match stale {
        Stale::Bundle(reported) => bundle_numbers(own, reported),
        Stale::Batch(reported) => {
            after_stale(own.batch_sequence, reported).map(|sequence| Numbers {
                bundle_version: None,
                batch_sequence: sequence,
            })
        }
    };
    numbers.map_err(|cause| node_fault(kept, cause))
}

/// The numbers after a `STALE` answer to the bundle: the bundle above the floor
/// the node reported, and the batch one above the highest sequence signed. A
/// batch with no successor is [`NodeFaultCause::NoSuccessor`], whatever the floor.
fn bundle_numbers(own: SignedFloor, reported: Option<u64>) -> Result<Numbers, NodeFaultCause> {
    match (
        after_stale(own.bundle_version, reported),
        successor(own.batch_sequence),
    ) {
        (Ok(version), Some(sequence)) => Ok(Numbers {
            bundle_version: Some(version),
            batch_sequence: sequence,
        }),
        (Err(NodeFaultCause::NoCurrentReported), _) => Err(NodeFaultCause::NoCurrentReported),
        (Err(NodeFaultCause::BeyondWindow), Some(_)) => Err(NodeFaultCause::BeyondWindow),
        _ => Err(NodeFaultCause::NoSuccessor),
    }
}

/// Signs `kept` again for the node that answered `stale`, writes the result and
/// returns it for the one send that follows. The order of a call: the removed
/// check, the list verified in this call, the state of the profile, then any
/// signature; the write is one transaction.
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] for a removed device; `DeviceNotListed` when
/// the verified list does not list the key as the active holder of its id;
/// [`ProfileError::PublicationNodeFault`] with its cause when there is no number
/// to sign (above the window, none reported, no successor);
/// [`ProfileError::PublicationChanged`] when the profile no longer holds the
/// publication that was sent or another write won; [`ProfileError::SignedFloorMalformed`];
/// the errors of the request that fetches the list and of signing.
pub(super) async fn resign<N, E>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    keys: &AccountKeys,
    kept: &PendingPublication,
    stale: Stale,
) -> Result<PendingPublication, E>
where
    N: DirectoryNode,
    E: From<SdkError> + From<ProfileError> + From<DeviceNotListed>,
{
    let _ = profile.refuse_sending_when_removed()?;
    let device = listed_device::<N, E>(directory, profile, keys).await?;
    require_unchanged(profile, kept)?;
    let stored = StoredFloor::read(profile, SignedFloor::of(kept))?;
    let numbers = decide(stored.floor, stale, kept)?;
    let bundle = match numbers.bundle_version {
        Some(version) => resign_bundle(profile, keys, &device, &kept.bundle, version)?,
        None => kept.bundle.clone(),
    };
    let held = held_prekeys(profile)?;
    let (batch, held) = fresh_batch(profile, keys, kept, held, numbers.batch_sequence)?;
    let signed = PendingPublication {
        node_peer_id: kept.node_peer_id.clone(),
        node_address: kept.node_address.clone(),
        bundle,
        batch,
    };
    write(profile, kept, &signed, &stored, &held)?;
    Ok(signed)
}

/// The list the node serves, observed and verified in this call, lists the key
/// of this device as the active holder of its id.
async fn listed_device<N, E>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    keys: &AccountKeys,
) -> Result<RemoteDevice, E>
where
    N: DirectoryNode,
    E: From<SdkError> + From<ProfileError> + From<DeviceNotListed>,
{
    let served = directory
        .fetch_device_list(*keys.account_id().as_bytes())
        .await
        .map_err(SdkError::from)?;
    let observed = served.observe(profile, keys.account_id(), keys)?;
    let list = VerifiedDeviceList::verify(observed.bytes(), keys, None).map_err(SdkError::from)?;
    let own_key = profile
        .device()
        .auth_key()
        .public_key()
        .map_err(ProfileError::from)?;
    match list.active_device(profile.device_id()) {
        Some(device) if *device.key() == own_key => Ok(device),
        _ => Err(DeviceNotListed.into()),
    }
}

/// The profile still holds exactly the publication that was sent.
fn require_unchanged(profile: &Profile, kept: &PendingPublication) -> Result<(), ProfileError> {
    match profile.publication_state()? {
        PublicationState::Interrupted(held) if *held == *kept => Ok(()),
        _ => Err(ProfileError::PublicationChanged),
    }
}

/// The kept bundle signed again at `version`: its public content is verified
/// first, so only what the account and the listing vouch for is signed.
fn resign_bundle(
    profile: &Profile,
    keys: &AccountKeys,
    device: &RemoteDevice,
    kept: &DeviceBundle,
    version: u64,
) -> Result<DeviceBundle, SdkError> {
    let public = VerifiedDeviceBundle::verify(kept, keys, device)
        .and_then(|verified| verified.public_bundle(None))
        .map_err(directory_error)?;
    sign_device_bundle(profile.device().auth_key(), version, &public).map_err(directory_error)
}

/// The private halves of the sealed set after a re-sign, with the stored bytes
/// they were read from.
struct HeldSet {
    prekeys: pigeon_crypto::prekeys::PrivatePrekeys,
    sealed: zeroize::Zeroizing<Vec<u8>>,
}

/// The sealed set of private prekeys as it stands, with the bytes it was read
/// from. A profile that holds none is not the one that kept the publication.
fn held_prekeys(profile: &Profile) -> Result<private_prekeys::HeldPrekeys, ProfileError> {
    private_prekeys::load_with_seal(
        &profile.database,
        &profile.root_key,
        profile.device().registration_id(),
        profile.device_id(),
    )?
    .ok_or(ProfileError::PublicationChanged)
}

/// A batch of new one-time keys at `sequence` for the node of `kept`, and the
/// sealed set `held` with their private halves added. The ids are claimed before
/// the transaction (a burned id is safe, 2.6 rule 4).
fn fresh_batch(
    profile: &Profile,
    keys: &AccountKeys,
    kept: &PendingPublication,
    held: private_prekeys::HeldPrekeys,
    sequence: u64,
) -> Result<(PrekeyBatch, HeldSet), SdkError> {
    let room = MAX_HELD_ONE_TIME_PREKEYS.saturating_sub(held.prekeys.one_time_prekey_ids().len());
    let count = kept.batch.one_time_prekeys.len().min(room);
    let claims = profile.prekey_id_claims()?;
    let drawn = generate_one_time_prekeys(count, &|id| claims.is_used(id));
    // A store failure inside the predicate shows up as a failed draw; the
    // failure itself is the better error.
    claims.finish()?;
    let (public, private) = drawn.map_err(directory_error)?;
    let batch = sign_prekey_batch(
        profile.device().auth_key(),
        &kept.node_peer_id,
        PrekeyBatchContent {
            account_id: keys.account_id(),
            device_id: profile.device_id(),
            sequence,
            one_time_prekeys: public,
        },
    )
    .map_err(directory_error)?;
    let mut prekeys = held.prekeys;
    prekeys.add_one_time_prekeys(private);
    Ok((
        batch,
        HeldSet {
            prekeys,
            sealed: held.sealed,
        },
    ))
}

/// The one transaction of a re-sign: the record `kept` becomes `signed`, the
/// counter is raised to what `signed` holds and the sealed set takes the new
/// private keys. A lost compare-and-swap rolls all of it back.
fn write(
    profile: &Profile,
    kept: &PendingPublication,
    signed: &PendingPublication,
    stored: &StoredFloor,
    held: &HeldSet,
) -> Result<(), ProfileError> {
    let old_record = kept.encode()?;
    let new_record = signed.encode()?;
    profile
        .database
        .transaction(|transaction| {
            if !transaction.replace_if(RECORD_NAME, &old_record, &new_record)? {
                return Err(StoreError::PrivatePrekeysChanged);
            }
            stored.raise_in(transaction, SignedFloor::of(signed))?;
            private_prekeys::replace_in(
                transaction,
                &profile.root_key,
                profile.device().registration_id(),
                profile.device_id(),
                &held.sealed,
                &held.prekeys,
            )
        })
        .map_err(publication_changed)
}

#[cfg(test)]
mod tests;
