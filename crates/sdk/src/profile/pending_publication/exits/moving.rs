// SPDX-License-Identifier: AGPL-3.0-only
//! The move of a kept publication to another node, 24 hours after the first
//! refusal (exit O1 of the parent module; spec section 1, decision row
//! "Re-sign window and publication exits"; ADR 0014 section 2.9).
//!
//! Reached only through `kept_for_this_node`, after the removed check and the
//! 24 hours. The bundle is not node-bound, so its bytes are kept and sent as
//! they are; the batch is signed for one node (ADR 0014 section 2.6 rule 3), so
//! the new node gets a fresh batch of new one-time keys, never the kept public
//! keys (some may have been served by the old node, rules 1 and 4).

use pigeon_crypto::identity_records::AccountKeys;

use super::{
    BatchFor, DeviceNotListed, Exit, PendingPublication, fresh_batch, held_prekeys, listed_device,
    node_fault, require_unchanged, successor, write,
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    port::DirectoryNode,
    profile::{
        NodeFaultCause, Profile, ProfileError,
        pending_publication::{
            retired::StoredRetired,
            signed_floor::{SignedFloor, StoredFloor},
        },
    },
};

/// Moves `kept` to the node of `directory`, reached at `node_address`, and
/// returns the moved publication for the send that follows.
///
/// The order: the list that node serves, verified in this call, lists the key
/// of this device as the active holder of its id; the profile still holds
/// `kept`; the counter and the retired list are read, and the batch sequence is
/// one above the highest the device signed; then the fresh batch is signed for
/// the peer id of this connection (never one read from an address) and written
/// in one transaction with the counter, the sealed set, the retired ids of the
/// kept batch and the end of the first refusal.
///
/// # Errors
/// `DeviceNotListed` when the verified list does not list the key as the active
/// holder of its id (nothing is signed, the first refusal stays);
/// [`ProfileError::PublicationChanged`] when the profile no longer holds `kept`
/// or another write won; [`ProfileError::PublicationNodeFault`] with
/// [`NodeFaultCause::NoSuccessor`] when no sequence is left to sign;
/// [`ProfileError::StoredRecordMalformed`] for a damaged `SignedFloor` or
/// `RetiredPrekeys` record; the errors of the request that fetches the list and
/// of signing.
pub(super) async fn move_to<N, E>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    keys: &AccountKeys,
    kept: &PendingPublication,
    node_address: &str,
) -> Result<PendingPublication, E>
where
    N: DirectoryNode,
    E: From<SdkError> + From<ProfileError> + From<DeviceNotListed>,
{
    let _ = listed_device::<N, E>(directory, profile, keys).await?;
    require_unchanged(profile, kept)?;
    let stored = StoredFloor::read(profile, SignedFloor::of(kept))?;
    let retired = StoredRetired::read(&profile.database)?;
    let sequence = successor(stored.floor.batch_sequence)
        .ok_or_else(|| node_fault(kept, NodeFaultCause::NoSuccessor))?;
    let node_peer_id = directory.node_peer_id();
    let batch_for = BatchFor {
        node_peer_id: &node_peer_id,
        count: kept.batch.one_time_prekeys.len(),
        sequence,
    };
    let (batch, held) = fresh_batch(profile, keys, &batch_for, held_prekeys(profile)?)?;
    let moved = PendingPublication {
        node_peer_id,
        node_address: node_address.to_owned(),
        bundle: kept.bundle.clone(),
        batch,
    };
    write(
        profile,
        kept,
        &moved,
        (&stored, &retired, &held),
        Exit::Move,
    )?;
    Ok(moved)
}

#[cfg(test)]
mod tests;
