// SPDX-License-Identifier: AGPL-3.0-only
//! What an answer to a refill batch means (ADR 0014 section 2.6.1; spec 4.9.6
//! rule (b)):
//!
//! - **An answer** that can be true of the batch confirms it: the keys counted in
//!   `rejected` (the last of the batch, since a node stores in order) leave the
//!   held set, and the keys the report shows gone are stamped (`custody`). One
//!   that cannot be true (`rejected` above the batch, `stored` below the keys
//!   kept or above the cap of 100) is [`RefillError::ReceiptInvalid`] and
//!   changes nothing.
//! - **A refusal** proves nothing was stored: the batch keys leave at once.
//! - **`STALE`** is a refusal too; its floor is handed back for one new batch.
//! - **Anything else** (a timeout, `INTERNAL`, an answer that does not parse)
//!   proves nothing: the keys and the signed bytes stay, to be sent again first.

use pigeon_proto::directory::PrekeyBatch;

use super::RefillError;
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::{SdkError, TransportError, is_refusal},
    port::DirectoryNode,
    profile::{
        Profile, ProfileError,
        pending_publication::{
            custody::{Answer, rejected_ids},
            exits::{Reported, stale_floor},
        },
    },
};

/// What the node said to a batch that was sent.
pub(super) enum Transmitted {
    /// The node took it and reported this; the answer is applied.
    Answered(PrekeyReceipt),
    /// The node refused it; the keys of the batch are dropped.
    Refused(TransportError),
    /// The node answered `STALE` with this floor; the keys are dropped.
    Stale(Option<u64>),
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
    reached: &mut bool,
) -> Result<Transmitted, RefillError> {
    let ids: Vec<u32> = batch.one_time_prekeys.iter().map(|key| key.id).collect();
    let permit = profile.refuse_sending_when_removed()?;
    *reached = true;
    match directory.publish_prekeys(batch.clone(), permit).await {
        Ok(receipt) => {
            let rejected = rejected_ids(receipt, &ids).ok_or(RefillError::ReceiptInvalid)?;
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
        Err(error) => match stale_floor(&error) {
            Some(Reported(current)) => {
                profile.settle(|state| state.drop_keys(&ids))?;
                Ok(Transmitted::Stale(current))
            }
            None if is_refusal(&error) => {
                profile.settle(|state| state.drop_keys(&ids))?;
                Ok(Transmitted::Refused(error))
            }
            None => Err(SdkError::from(error).into()),
        },
    }
}

impl Profile {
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
        let Some(rejected) = rejected_ids(receipt, &ids) else {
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
