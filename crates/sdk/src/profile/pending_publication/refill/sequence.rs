// SPDX-License-Identifier: AGPL-3.0-only
//! The batch sequence of a refill (ADR 0014 section 2.6 rule 3): one number per
//! node, strictly above the node's floor, recorded before the batch is signed
//! so a stop never lets a number be used twice. It is one above the larger of
//! the highest sequence sent to this node (`pigeon_store::batch_sequence`) and
//! the highest signed anywhere (`publication.signed.v1`, the floor of a first
//! batch, re-sign or move). A malformed record of the node is replaced by a
//! number above the signed counter; a `STALE` floor only applies its window
//! above that counter (ADR 0014 section 2.6.2, "Recovery of a malformed
//! record").

use pigeon_core::registration::resign::{FIRST_SIGNED, SignedFloor, after_stale, successor};
use pigeon_store::{
    batch_sequence,
    error::{BatchSequenceError, StoreError},
};

use super::RefillError;
use crate::profile::{
    NodeFaultCause, Profile, pending_publication::signed_floor::StoredFloor,
    transaction::SWAP_ROUNDS,
};

/// A sequence recorded for a node, and the signed counter it will raise.
pub(super) struct Reserved {
    /// The highest sequence this device had signed when the number was taken
    /// (`own_sequence`): the list of a node is offered only while it is the
    /// sequence of that list. After a recovery it is the recovered number, which
    /// no list has, so the keys held back for the node are retired.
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Start {
    /// One above the highest signed.
    #[default]
    Next,
    /// A node answered `STALE` with this floor: `max(own, current) + 1`, when
    /// `current` is at most 1 024 above `own` (spec 4.9.6 rule (b)).
    AfterStale(Option<u64>),
}

/// Takes the sequence for `node_peer_id` from `start` and records it, reading
/// again when another handle recorded one first. Errors: `NoBatchSequence`,
/// `NodeFault` for an unanswered `STALE` floor, `SequenceContended` after
/// [`SWAP_ROUNDS`] lost races, the counter-read errors, and
/// `BatchSequenceMalformed` for a malformed record with no counter.
pub(super) fn reserve(
    profile: &Profile,
    node_peer_id: &[u8],
    start: Start,
) -> Result<Reserved, RefillError> {
    for _ in 0..SWAP_ROUNDS {
        let reserved = match batch_sequence::highest_sent(&profile.database, node_peer_id) {
            Ok(highest_sent) => reserve_above(profile, node_peer_id, start, highest_sent)?,
            Err(StoreError::BatchSequence(BatchSequenceError::BatchSequenceMalformed)) => {
                recover(profile, node_peer_id, start)?
            }
            Err(error) => return Err(error.into()),
        };
        if let Some(reserved) = reserved {
            return Ok(reserved);
        }
    }
    Err(RefillError::SequenceContended)
}

/// Records the number above `highest_sent` and the signed counter; `None` when
/// another handle recorded one meanwhile.
fn reserve_above(
    profile: &Profile,
    node_peer_id: &[u8],
    start: Start,
    highest_sent: Option<u64>,
) -> Result<Option<Reserved>, RefillError> {
    let floor = StoredFloor::read(profile, FIRST_SIGNED)?;
    let own = own_sequence(highest_sent, floor.floor.batch_sequence);
    let sequence = number_from(start, own)?;
    between_read_and_record();
    match batch_sequence::record_sent(&profile.database, node_peer_id, sequence) {
        Ok(()) => Ok(Some(Reserved {
            own,
            sequence,
            floor,
        })),
        Err(StoreError::BatchSequence(
            BatchSequenceError::BatchSequenceChanged | BatchSequenceError::BatchSequenceNotHigher,
        )) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Replaces the malformed record of `node_peer_id` by the number `start` gives
/// above the signed counter, which is at or above every sequence this device
/// signed; `None` when another handle wrote the record meanwhile. A device with
/// no counter cannot know what it signed, so nothing is guessed or written.
fn recover(
    profile: &Profile,
    node_peer_id: &[u8],
    start: Start,
) -> Result<Option<Reserved>, RefillError> {
    let Some(malformed) = batch_sequence::malformed_record(&profile.database, node_peer_id)? else {
        return Ok(None);
    };
    let floor = StoredFloor::read(profile, SignedFloor::NOTHING)?;
    // A stored counter is at least 1, so nothing signed means no record.
    if floor.floor.batch_sequence == SignedFloor::NOTHING.batch_sequence {
        return Err(StoreError::BatchSequence(BatchSequenceError::BatchSequenceMalformed).into());
    }
    let sequence = number_from(start, floor.floor.batch_sequence)?;
    between_read_and_record();
    match batch_sequence::replace_malformed(&profile.database, &malformed, sequence) {
        Ok(()) => {
            tracing::warn!("a malformed batch sequence record was replaced");
            Ok(Some(Reserved {
                own: sequence,
                sequence,
                floor,
            }))
        }
        Err(StoreError::BatchSequence(BatchSequenceError::BatchSequenceChanged)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The number to sign from `start` when `own` is the highest one signed.
fn number_from(start: Start, own: u64) -> Result<u64, RefillError> {
    match start {
        Start::Next => successor(own).ok_or(RefillError::NoBatchSequence),
        Start::AfterStale(current) => after_stale(own, current)
            .map_err(|refusal| RefillError::NodeFault(NodeFaultCause::of_refusal(refusal))),
    }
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
