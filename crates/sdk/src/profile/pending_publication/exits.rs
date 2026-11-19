// SPDX-License-Identifier: AGPL-3.0-only
//! The two ways out of a kept publication that cannot be sent as it is (ADR
//! 0014 sections 2.6 and 2.9; spec section 1, decision row "Re-sign window and
//! publication exits"): a resend that a node answers `STALE` is signed again
//! above the floor the node reports (exit O2, [`resign`]), and a publication
//! signed for a node that never returns moves to another node 24 hours after
//! the first refusal (exit O1, [`kept_for_this_node`]).
//!
//! # When O2 applies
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
//!   replaced batch stay held, retired: they are wiped 30 days after the new
//!   batch is published (`retired`).
//! - **One transaction.** The new record, the raised counter, the sealed set
//!   with the added private keys and the retired ids of the replaced batch are
//!   written together or not at all, and the request leaves only after the
//!   commit.
//!
//! # O1: a node that never returns
//!
//! The batch is signed for one node only (2.6 rule 3). A call at another node
//! is refused, with no request, and the first refusal is stored
//! (`first_refusal`). At or after 24 hours from it, a call at another node
//! moves the publication there (`moving`): after the removed check and a list
//! verified at that node in the same call, a fresh batch of new one-time keys
//! is signed for the peer id of that connection at one above the highest
//! sequence signed, the bundle bytes are kept, and the kept batch's keys are
//! retired. A `STALE` answer to the kept bundle at the new node then takes the
//! O2 way, once. Every path (the linking tail, `activate`, `finish`, `resume`)
//! calls [`kept_for_this_node`] before it sends a kept publication, so this
//! decision exists once.

use pigeon_core::{account::Account, error::CoreError};
use pigeon_crypto::{
    clock::Clock,
    device_bundle::{VerifiedDeviceBundle, sign_device_bundle},
    error::DirectoryError,
    identity_records::{
        AccountKeys,
        device_list::{RemoteDevice, VerifiedDeviceList},
    },
};
use pigeon_net::directory::ErrorCode;
use pigeon_proto::directory::DeviceBundle;
use pigeon_store::error::{PrekeyError, StoreError};

use super::{
    PendingPublication, PublicationState, first_refusal,
    retired::StoredRetired,
    signed_floor::{SignedFloor, StoredFloor},
    unix_seconds,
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

mod moving;
mod replacement;

use replacement::{BatchFor, Exit, fresh_batch, held_prekeys, write};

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

/// The kept publication to send over `directory` (exit O1, see the module
/// documentation): `kept` itself when it is signed for that node; otherwise a
/// refusal that stores the first refusal and makes no request, or, at or after
/// 24 hours from that refusal, the publication moved to that node.
///
/// The order: the removed check, the first refusal (a local record), then on
/// the move only the list verified at that node, the state of the profile and
/// any signature; the move is one transaction and nothing is sent here.
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError::ClockUnusable`]
/// for a clock at or before 1970 (nothing is written); `ForAnotherNode` inside
/// the 24 hours; [`ProfileError::FirstRefusalMalformed`]; and the errors of the
/// move ([`DeviceNotListed`], [`ProfileError::PublicationChanged`],
/// [`ProfileError::SignedFloorMalformed`], [`ProfileError::RetiredPrekeysMalformed`],
/// the request that fetches the list and signing).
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
    let now = unix_seconds(reached.clock).ok_or(SdkError::ClockUnusable)?;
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
pub(super) fn publication_changed(error: StoreError) -> ProfileError {
    match error {
        StoreError::Prekey(PrekeyError::PrivatePrekeysChanged) => ProfileError::PublicationChanged,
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
    let retired = StoredRetired::read(&profile.database)?;
    let numbers = decide(stored.floor, stale, kept)?;
    let bundle = match numbers.bundle_version {
        Some(version) => {
            let own = profile.stored_account()?;
            resign_bundle(profile, (keys, &own), &device, &kept.bundle, version)?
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
        (&stored, &retired, &held),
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
    (keys, own): (&AccountKeys, &Account),
    device: &RemoteDevice,
    kept: &DeviceBundle,
    version: u64,
) -> Result<DeviceBundle, SdkError> {
    let public = VerifiedDeviceBundle::verify(kept, keys, device)
        .and_then(|verified| verified.public_bundle(None))
        .map_err(directory_error)?;
    sign_device_bundle(profile.device().auth_key(), own.keys()?, version, &public)
        .map_err(directory_error)
}

#[cfg(test)]
mod tests;
