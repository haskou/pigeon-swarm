// SPDX-License-Identifier: AGPL-3.0-only
//! The batch sequence of a refill (ADR 0014 section 2.6 rule 3): one number per
//! node, strictly above the node's floor, recorded before the batch is signed
//! so that a stop never lets a number be used twice.
//!
//! The number is one above the larger of the highest sequence sent to this node
//! (`pigeon_store::batch_sequence`) and the highest batch sequence the device
//! signed anywhere (`publication.signed.v1`): the first batch of a device and
//! the batches of a re-sign or a move are signed without a record per node, so
//! the signed counter is the floor those leave behind.

use pigeon_core::registration::FIRST_VERSION;
use pigeon_store::{
    batch_sequence,
    error::{BatchSequenceError, StoreError},
};

use super::RefillError;
use crate::profile::{
    Profile,
    pending_publication::{
        exits::{after_stale, successor},
        signed_floor::{SignedFloor, StoredFloor},
    },
};

/// How many times a number is taken again after another handle recorded one
/// for the same node between the read and the write.
const ATTEMPTS: usize = 3;

/// What a profile that holds no signed counter has signed: its first bundle and
/// batch, at [`FIRST_VERSION`] (the creation of the identity writes no counter).
pub(in crate::profile::pending_publication) const FIRST_SIGNED: SignedFloor = SignedFloor {
    bundle_version: FIRST_VERSION,
    batch_sequence: FIRST_VERSION,
};

/// A sequence recorded for a node, and the signed counter it will raise.
pub(super) struct Reserved {
    /// The highest sequence this device had signed when the number was taken
    /// (`own_sequence`): the list of a node is offered only while it is the
    /// sequence of that list.
    pub(super) own: u64,
    /// The number to sign the batch at.
    pub(super) sequence: u64,
    /// The signed counter as it was read, for the compare-and-swap that raises it.
    pub(super) floor: StoredFloor,
}

/// The highest sequence this device signed, as far as it knows: the larger of
/// the highest sent to the node and the signed counter.
pub(super) fn own_sequence(highest_sent: Option<u64>, signed: u64) -> u64 {
    highest_sent.map_or(signed, |sent| sent.max(signed))
}

/// The number above `highest_sent` and `signed`, or `None` when there is none:
/// the largest `u64` is never signed (ADR 0014 section 2.9), and no addition
/// overflows.
#[cfg(test)]
pub(super) fn next_sequence(highest_sent: Option<u64>, signed: u64) -> Option<u64> {
    successor(own_sequence(highest_sent, signed))
}

/// Where the number of a batch starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Start {
    /// One above the highest signed.
    Next,
    /// A node answered `STALE` with this floor: `max(own, current) + 1`, when
    /// `current` is at most 1 024 above `own` (spec 4.9.6 rule (b)).
    AfterStale(Option<u64>),
}

/// Takes the sequence for `node_peer_id` from `start` and records it with
/// `record_sent`, reading again when another handle recorded one first.
///
/// # Errors
/// [`RefillError::NoBatchSequence`] when none is left, [`RefillError::NodeFault`]
/// when a `STALE` floor is not answered, [`RefillError::SequenceContended`]
/// after [`ATTEMPTS`] lost races, the errors of reading the counters, and
/// `NodePeerIdInvalid` (a peer id of no bytes or above 255) as
/// [`RefillError::Store`].
pub(super) fn reserve(
    profile: &Profile,
    node_peer_id: &[u8],
    start: Start,
) -> Result<Reserved, RefillError> {
    for _ in 0..ATTEMPTS {
        let highest_sent = batch_sequence::highest_sent(&profile.database, node_peer_id)?;
        let floor = StoredFloor::read(profile, FIRST_SIGNED)?;
        let own = own_sequence(highest_sent, floor.floor.batch_sequence);
        let sequence = match start {
            Start::Next => successor(own).ok_or(RefillError::NoBatchSequence)?,
            Start::AfterStale(current) => {
                after_stale(own, current).map_err(RefillError::NodeFault)?
            }
        };
        between_read_and_record();
        match batch_sequence::record_sent(&profile.database, node_peer_id, sequence) {
            Ok(()) => {
                return Ok(Reserved {
                    own,
                    sequence,
                    floor,
                });
            }
            // Another handle recorded a number meanwhile: read again.
            Err(StoreError::BatchSequence(
                BatchSequenceError::BatchSequenceChanged
                | BatchSequenceError::BatchSequenceNotHigher,
            )) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(RefillError::SequenceContended)
}

/// Runs between reading the highest sequence and recording the next, so a test
/// can make another handle record one in that gap. Nothing in a release build.
#[cfg(test)]
fn between_read_and_record() {
    super::tests::run_between_read_and_record_hook();
}

/// Nothing happens between the read and the record outside tests.
#[cfg(not(test))]
const fn between_read_and_record() {}
