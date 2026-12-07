// SPDX-License-Identifier: AGPL-3.0-only
//! The two exits of a kept publication that cannot be sent as it is (ADR 0014
//! sections 2.6.1, 2.9.1 and 8): O2 signs again above the floor a
//! node reports after `STALE` ([`resign`]); O1 moves a publication signed for a
//! node that never returns to another node 24 hours after the first refusal
//! ([`kept_for_this_node`]).
//!
//! `reported` is a hint, not a value to adopt: the device signs at `max(own,
//! reported) + 1` only inside `RESIGN_WINDOW` of
//! `pigeon_core::registration::resign`, else the answer is a node fault with
//! its [`NodeFaultCause`] and nothing is signed. The batch is always fresh: a
//! kept key may have been served before the purge, and publishing it again
//! could hand one key to two senders; the replaced batch's private keys stay
//! held, retired. The new record, counter and retired ids are one transaction;
//! the request leaves after the commit. Every path calls both decisions, so
//! each exists once.

use pigeon_core::{
    account::Account,
    registration::resign::{Numbers, Reported, ResignRefusal, SignedFloor, Stale, decide},
};
use pigeon_crypto::{
    clock::Clock,
    device_bundle::VerifiedDeviceBundle,
    identity_records::{
        AccountKeys,
        device_list::{RemoteDevice, VerifiedDeviceList},
    },
};
use pigeon_proto::directory::DeviceBundle;
use pigeon_proto::directory::ErrorCode;
use pigeon_store::error::{PrekeyError, StoreError};

use super::{
    PendingPublication, PublicationState, first_refusal,
    new_batch::{BatchFor, directory_error},
    publication_stamp_seconds,
    retired::StoredRetired,
    signed_floor::StoredFloor,
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    port::DirectoryNode,
    profile::{NodeFaultCause, Profile, ProfileError},
};

mod moving;
mod replacement;

use replacement::{Exit, fresh_batch, held_prekeys, write};

/// The list a node serves does not list this device's key as the active holder
/// of its id, so nothing is signed. Each path maps it to its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeviceNotListed;

/// A kept publication is signed for another node than the one this call
/// reached, and the 24 hours after the first refusal have not passed: nothing
/// was signed and no request was made. Each path maps it to its own error.
/// Public data only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ForAnotherNode {
    /// The address of the node the publication is signed for.
    pub(crate) node_address: String,
    /// The peer id of that node.
    pub(crate) node_peer_id: Vec<u8>,
    /// From this Unix second on, a call at another node moves the publication.
    pub(crate) may_move_after: u64,
}

/// The node a call reached and the clock of the call: what the O1 decision
/// needs besides the connection.
#[derive(Clone, Copy)]
pub(crate) struct Reached<'a> {
    /// The address the connection was opened to, kept in the record of a move.
    pub(crate) node_address: &'a str,
    /// The clock of the call: the first refusal and the 24 hours are on it.
    pub(crate) clock: &'a dyn Clock,
}

/// The kept publication to send over `directory` (exit O1, module
/// documentation): `kept` itself when signed for that node; otherwise a refusal
/// that stores the first refusal and makes no request, or, 24 hours or more
/// after it, the publication moved to that node. Nothing is sent here; the
/// removed check and the first refusal (local) come before any request.
pub(crate) async fn kept_for_this_node<N, E>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    keys: &AccountKeys,
    kept: PendingPublication,
    reached: Reached<'_>,
) -> Result<PendingPublication, E>
where
    N: DirectoryNode,
    E: From<SdkError> + From<ProfileError> + From<DeviceNotListed> + From<ForAnotherNode>,
{
    if kept.node_peer_id == directory.node_peer_id() {
        return Ok(kept);
    }
    let _ = profile.refuse_sending_when_removed()?;
    let now = publication_stamp_seconds(reached.clock)?;
    let first = first_refusal::record_first_refusal(profile, now)?;
    if !first.allows_move_at(now) {
        return Err(ForAnotherNode {
            node_address: kept.node_address,
            node_peer_id: kept.node_peer_id,
            may_move_after: first.may_move_after(),
        }
        .into());
    }
    moving::move_to::<N, E>(directory, profile, keys, &kept, reached.node_address).await
}

/// The floor `error` reports, if it is a `STALE` answer; `None` for any other
/// failure.
#[expect(clippy::wildcard_enum_match_arm, reason = "TransportError: rest None")]
pub(super) const fn stale_floor(error: &TransportError) -> Option<Reported> {
    match error {
        TransportError::DirectoryRefused {
            code: ErrorCode::Stale,
            current,
        } => Some(Reported(*current)),
        _ => None,
    }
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

pub(super) fn node_fault(kept: &PendingPublication, cause: NodeFaultCause) -> ProfileError {
    ProfileError::PublicationNodeFault {
        node_address: kept.node_address().to_owned(),
        cause,
    }
}

/// The error of a lost compare-and-swap of a publication write
/// ([`PrekeyError::PrivatePrekeysChanged`] stands for each of them inside the
/// transaction) as the profile's typed error; any other store error is kept.
#[expect(clippy::wildcard_enum_match_arm, reason = "StoreError: rest is kept")]
pub(in crate::profile) fn publication_changed(error: StoreError) -> ProfileError {
    match error {
        StoreError::Prekey(PrekeyError::PrivatePrekeysChanged) => ProfileError::PublicationChanged,
        other => other.into(),
    }
}

/// Decides the numbers of a re-sign from the floor of the device and the
/// answer, or the node fault, with its cause, when there is none to sign.
fn numbers_for(
    own: SignedFloor,
    stale: Stale,
    kept: &PendingPublication,
) -> Result<Numbers, ProfileError> {
    decide(own, stale).map_err(|refusal| node_fault(kept, NodeFaultCause::of_refusal(refusal)))
}

impl NodeFaultCause {
    /// The fault that a refusal to sign again stands for.
    pub(super) fn of_refusal(refusal: ResignRefusal) -> Self {
        match refusal {
            ResignRefusal::BeyondWindow => Self::BeyondWindow,
            ResignRefusal::NoCurrentReported => Self::NoCurrentReported,
            ResignRefusal::NoSuccessor => Self::NoSuccessor,
        }
    }
}

/// Signs `kept` again for the node that answered `stale`, writes the result and
/// returns it for the one send. In order: the removed check, the list verified
/// in this call, the profile state, then any signature; the write is one
/// transaction.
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
    let stored = StoredFloor::read(profile, kept.signed_floor())?;
    let retired = StoredRetired::read(&profile.database)?;
    let numbers = numbers_for(stored.floor, stale, kept)?;
    let bundle = match numbers.bundle_version {
        Some(version) => {
            let own = profile.stored_account()?;
            resign_bundle(profile, keys, &own, &device, &kept.bundle, version)?
        }
        None => kept.bundle.clone(),
    };
    let held = held_prekeys(profile)?;
    let batch_for = BatchFor {
        node_peer_id: &kept.node_peer_id,
        count: kept.batch.one_time_prekeys.len(),
        sequence: numbers.batch_sequence,
    };
    let (batch, held) = fresh_batch(profile, keys, &batch_for, held)?;
    let signed = PendingPublication {
        node_peer_id: kept.node_peer_id.clone(),
        node_address: kept.node_address.clone(),
        bundle,
        batch,
    };
    write(
        profile,
        kept,
        &signed,
        &stored,
        &retired,
        &held,
        Exit::Resign,
    )?;
    Ok(signed)
}

/// The list the node serves, observed and verified in this call, lists the key
/// of this device as the active holder of its id.
pub(super) async fn listed_device<N, E>(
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
    let observed = served.observe_crypto(profile, keys.account_id(), keys)?;
    let list = VerifiedDeviceList::verify(observed.bytes(), keys, None).map_err(SdkError::from)?;
    let own_key = profile.signer().public_key().map_err(ProfileError::from)?;
    match list.active_device(profile.crypto_device_id()) {
        Some(device) if *device.key() == own_key => Ok(device),
        _ => Err(DeviceNotListed.into()),
    }
}

/// The profile still holds exactly the publication that was sent.
pub(super) fn require_unchanged(
    profile: &Profile,
    kept: &PendingPublication,
) -> Result<(), ProfileError> {
    match profile.publication_state()? {
        PublicationState::Interrupted(held) if *held == *kept => Ok(()),
        PublicationState::Fresh
        | PublicationState::Interrupted(_)
        | PublicationState::Published => Err(ProfileError::PublicationChanged),
    }
}

/// The kept bundle signed again at `version`: its public content is verified
/// first under `keys`, so only what the account and the listing vouch for is
/// signed, and it is signed for the keys of `own`, the account of the seed the
/// profile keeps (ADR 0001 section 2.11), never for the served document's.
fn resign_bundle(
    profile: &Profile,
    keys: &AccountKeys,
    own: &Account,
    device: &RemoteDevice,
    kept: &DeviceBundle,
    version: u64,
) -> Result<DeviceBundle, SdkError> {
    let signer = profile.permitted_signer()?;
    let public = VerifiedDeviceBundle::verify(kept, keys, device)
        .and_then(|verified| verified.public_bundle(None))
        .map_err(directory_error)?;
    signer
        .device_bundle(own.keys()?, version, &public)
        .map_err(directory_error)
}

#[cfg(test)]
mod tests;
