// SPDX-License-Identifier: AGPL-3.0-only
//! What an answer to a refill batch means (ADR 0014 section 2.6.1; spec 4.9.6
//! rule (b)). No answer frees a key: every key stays in the held set until a
//! first message spends it or the retired list wipes it.
//!
//! - **A report** that can be true of the batch confirms it: the keys counted in
//!   `rejected` (the last of the batch, since a node stores in order) go on the
//!   list of the node, and the keys the report shows gone are stamped
//!   (`custody`). One that cannot be true (`rejected` above the batch, `stored`
//!   below the keys kept or above the cap of 100) is [`RefillError::ReceiptInvalid`]
//!   and changes nothing.
//! - **A refusal** of the first request of a batch shows that an honest node
//!   stored nothing: the keys of the batch that were drawn in this call go on the
//!   list, and the keys it took from the list are retired.
//! - **`STALE`** is a refusal too; its floor is handed back, and the first request
//!   is signed once more above it with the same keys.
//! - **A refusal or `STALE` of bytes sent again** proves nothing about the request
//!   before it: every key of the batch is retired.
//! - **Anything else** (a timeout, `INTERNAL`, an answer that does not parse)
//!   proves nothing: the keys and the signed bytes stay, to be sent again first.

use std::cell::Cell;

use pigeon_core::registration::{
    custody::{Answer, Refusal, rejected_ids},
    resign::Reported,
};
use pigeon_proto::directory::PrekeyBatch;

use super::RefillError;
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::{SdkError, TransportError, is_refusal},
    port::DirectoryNode,
    profile::{Profile, ProfileError, pending_publication::exits::stale_floor},
};

/// How a batch came to be sent.
pub(super) enum Origin<'a> {
    /// The call signed it and sends it for the first time; these are the ids it
    /// took from the list of the node.
    First {
        /// The ids of the batch that came from the list.
        taken: &'a [u32],
    },
    /// The signed bytes were kept by an earlier call or another handle and are
    /// sent again.
    Resent,
}

/// What the node said to a batch that was sent.
pub(super) enum Transmitted {
    /// The node took it and reported this; the answer is applied.
    Answered(PrekeyReceipt),
    /// The node refused it; its keys are listed or retired.
    Refused(TransportError),
    /// The node answered `STALE` with this floor; its keys are listed or retired.
    Stale {
        /// The floor the node reported, if it gave one.
        current: Option<u64>,
        /// Whether the batch was the first request of this call, whose keys are
        /// now listed and may be signed again above the floor.
        first_request: bool,
    },
}

/// Sends `batch` to the node and applies what it answers (the module
/// documentation). `reached` is set once the batch is handed to the node's
/// connection, whatever comes back.
///
/// # Errors
/// [`RefillError::ReceiptInvalid`] for an answer that cannot be true,
/// [`RefillError::Sdk`] for a failure that proves nothing (the batch stays
/// unconfirmed), and the errors of writing the records.
pub(super) async fn transmit<N: DirectoryNode>(
    profile: &Profile,
    directory: &mut DirectoryClient<N>,
    node_peer_id: &[u8],
    batch: PrekeyBatch,
    origin: Origin<'_>,
    reached: &mut bool,
) -> Result<Transmitted, RefillError> {
    let ids: Vec<u32> = batch.one_time_prekeys.iter().map(|key| key.id).collect();
    let permit = profile.refuse_sending_when_removed()?;
    *reached = true;
    match directory.publish_prekeys(batch.clone(), permit).await {
        Ok(receipt) => {
            let rejected = rejected_ids(receipt.stored, receipt.rejected, &ids)
                .ok_or(RefillError::ReceiptInvalid)?;
            let now = profile.custody_time();
            profile.settle(|state| {
                state.apply_answer(&Answer {
                    peer_id: node_peer_id,
                    sequence: batch.sequence,
                    stored: receipt.stored,
                    rejected: &rejected,
                    now,
                });
            })?;
            Ok(Transmitted::Answered(receipt))
        }
        Err(error) => {
            let refusal = Refusal {
                peer_id: node_peer_id,
                sequence: batch.sequence,
                taken: match origin {
                    Origin::First { taken } => Some(taken),
                    Origin::Resent => None,
                },
            };
            match stale_floor(&error) {
                Some(Reported(current)) => {
                    let first_request = profile.refuse_batch(&refusal)?;
                    Ok(Transmitted::Stale {
                        current,
                        first_request,
                    })
                }
                None if is_refusal(&error) => {
                    profile.refuse_batch(&refusal)?;
                    Ok(Transmitted::Refused(error))
                }
                None => Err(SdkError::from(error).into()),
            }
        }
    }
}

impl Profile {
    /// Applies a refusal or a `STALE` answer to a kept batch at the time of the
    /// profile's clock; whether it answered the first request of the signer.
    fn refuse_batch(&self, refusal: &Refusal<'_>) -> Result<bool, RefillError> {
        let now = self.custody_time();
        let first_request = Cell::new(false);
        self.settle(|state| first_request.set(state.refuse(refusal, now)))?;
        Ok(first_request.get())
    }

    /// The node took `batch` (signed for the node `node_peer_id`) and reported
    /// `receipt`: confirms it in the ledger and stamps the keys the report
    /// shows gone. The path that signed it sent it itself, so no resend is
    /// kept; a report that cannot be true leaves it unconfirmed.
    ///
    /// # Errors
    /// [`ProfileError::PublicationChanged`] when another handle kept changing
    /// the records or the held set is gone; the damaged-record and store errors.
    pub(crate) fn confirm_published_batch(
        &self,
        node_peer_id: &[u8],
        batch: &PrekeyBatch,
        receipt: PrekeyReceipt,
    ) -> Result<(), ProfileError> {
        let ids: Vec<u32> = batch.one_time_prekeys.iter().map(|key| key.id).collect();
        let Some(rejected) = rejected_ids(receipt.stored, receipt.rejected, &ids) else {
            return Ok(());
        };
        let now = self.custody_time();
        self.settle(|state| {
            state.apply_answer(&Answer {
                peer_id: node_peer_id,
                sequence: batch.sequence,
                stored: receipt.stored,
                rejected: &rejected,
                now,
            });
        })
        .map_err(profile_error)
    }
}

/// The profile's error for a failed write of the records of an answer.
fn profile_error(error: RefillError) -> ProfileError {
    match error {
        RefillError::Profile(error) => error,
        RefillError::Store(error) => ProfileError::Store(error),
        RefillError::Sdk(_)
        | RefillError::PublicationInProgress
        | RefillError::NoHeldPrekeys
        | RefillError::NoBatchSequence
        | RefillError::NodeFault(_)
        | RefillError::SequenceContended
        | RefillError::HeldPrekeysContended
        | RefillError::OverCap
        | RefillError::RepeatedId
        | RefillError::Crypto(_)
        | RefillError::ReceiptInvalid => ProfileError::PublicationChanged,
    }
}
