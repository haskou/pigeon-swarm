// SPDX-License-Identifier: AGPL-3.0-only
//! The commit of a send (ADR 0011 section 2.6, R4 and point 6.5): the session row is written in the
//! transaction that checks the stored contact against the record the holder of the device id was
//! read from, so a revocation stored after that read stops the blob.
//!
//! [`ensure_holder`] checks the holder on the contact the commit compares against: a revocation
//! that lands while the send waits for a bundle is already in the contact it stores, so a
//! compare-and-swap alone would pass. [`pin_holder`] keeps the holder the same in every round: a
//! list that gives the id to another key is not followed, the caller decides what a new holder
//! gets. The same transaction reads the trust record again (spec section 3.2, `trust.rs`): an
//! identity change marked while the message was sealed blocks a verified contact, and a text kept
//! as a pending row (ADR 0021 section 2.6.2, "Pending") whether the contact is verified or not. A
//! failed commit drops the blob with nothing written and the caller reads again (`SWAP_ROUNDS`
//! rounds).
//!
//! A kept send (`queue.rs`) writes its copy in the same transaction, a text with the base key of
//! the session state it was sealed on: the blob is the only copy once the ratchet moved, so both
//! are stored or none, and a cap of the outbox rolls both back. A state that was started because a
//! text got no answer on the one before it makes the other texts of that silent state due in the
//! same transaction (ADR 0021 section 2.6.2, "Re-seal").
//!
//! The same transaction asks whether the use of the network the send began in still lasts
//! (`profile/network_use.rs`): a send that waited for a node while the user ended that use commits
//! nothing, and its blob is dropped.

use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::{
    error::DirectoryError, identity_records::device_list::RemoteDevice,
    session::record::SessionRecordAddress,
};
use pigeon_store::{
    outbox::{SealedBlob, StateBaseKey, make_due_in},
    sessions::SessionRows,
};

use super::{
    Profile, before_send_commit,
    queue::{Entry, QueueCopy, refusal_of},
};
use crate::{
    error::SdkError,
    profile::{
        devices::{
            grants::send::{DeviceAndBasis, SendContent},
            own_records::PublishedRecords,
        },
        directory::{holder::same_holder, stored_contacts::ReadContact, trust::send_gate_in},
        sessions::session_commit_error,
    },
};

/// Fixes the device a send is for at its first round, and refuses a later round
/// whose holder of the id is another key. Errors:
/// [`DirectoryError::DeviceNotActive`] (as [`SdkError::PeerBundle`]) when
/// `holder` is not the device the first round chose.
pub(super) fn pin_holder(
    chosen: &mut Option<RemoteDevice>,
    holder: RemoteDevice,
) -> Result<(), SdkError> {
    match chosen {
        Some(pinned) if !same_holder(pinned, &holder) => {
            Err(DirectoryError::DeviceNotActive.into())
        }
        Some(_) => Ok(()),
        None => {
            *chosen = Some(holder);
            Ok(())
        }
    }
}

/// Checks that `device` still is the active holder of its id in `basis`
/// (`StoredContact::ensure_holder`). Errors:
/// [`DirectoryError::DeviceNotActive`] (as [`SdkError::PeerBundle`]) when the
/// contact lists no active key under that id, or another key.
fn ensure_holder(basis: &ReadContact, device: &RemoteDevice) -> Result<(), SdkError> {
    basis
        .contact
        .ensure_holder(device)
        .map(|_holder| ())
        .ok_or_else(|| DirectoryError::DeviceNotActive.into())
}

impl Profile {
    /// Seals on `conversation`, then writes its record in one transaction that
    /// also checks the stored contact is still `target.basis`; the blob is
    /// returned only after the write succeeded, else the caller reads again.
    /// `target.device` must still be the active holder of its id in
    /// `target.basis`, and only then may a write grant go with `content`
    /// (`devices/grants/send.rs`). With a `queue`, the sealed blob is stored
    /// as a queued copy for `target.device` in the same transaction, so a copy
    /// the caller then fails to send is sent again by the drain. `silent` is the state that
    /// `conversation` just replaced because the text of `queue` got no answer on it: the other
    /// texts for the device in the network of `queue` that a node took and that were sealed on it
    /// are due from now on. The silence in one network makes no copy of another due.
    pub(super) fn seal_and_commit(
        &self,
        conversation: &mut OutboundConversation,
        content: &SendContent<'_>,
        own_records: &PublishedRecords,
        target: DeviceAndBasis<'_>,
        queue: Option<&QueueCopy>,
        silent: Option<&StateBaseKey>,
    ) -> Result<Vec<u8>, SdkError> {
        let DeviceAndBasis { basis, device } = target;
        ensure_holder(basis, device)?;
        let silent = silent
            .zip(queue)
            .map(|(state, queue)| {
                let of = (state, queue.route.network());
                SessionRecordAddress::of(device).map(|address| (address, of))
            })
            .transpose()?;
        // Before the seal: a clock that cannot stamp the copy refuses the send
        // before the ratchet moves.
        let now = queue.map(|_| self.outbox_now()).transpose()?.unwrap_or(0);
        let blob = self.seal_content(conversation, content, own_records, target)?;
        // Read after the seal, so it names the state the blob was sealed on, and stored with it.
        let state = queue
            .map(|_| {
                StateBaseKey::from_bytes(&conversation.current_base_key()?).map_err(SdkError::from)
            })
            .transpose()?;
        before_send_commit();
        let mut blocked = None;
        let mut written = None;
        let mut history_failed = None;
        let committed = self.commit_on_unchanged_contact(basis, |transaction| {
            match send_gate_in(transaction, basis.contact.account_id_crypto())? {
                Err(block) => {
                    // Nothing of the send is stored: the session step stays out.
                    blocked = Some(block);
                    return Ok(());
                }
                // A kept text is sealed with no report to show a warning in: a mark that is
                // stored after the drain read the gate holds it back, verified or not.
                Ok(gate) if gate.warns() && queue.is_some_and(QueueCopy::is_kept) => {
                    blocked = Some(SdkError::VerifiedIdentityChanged);
                    return Ok(());
                }
                Ok(_) => {}
            }
            conversation
                .commit(&mut SessionRows::new(transaction))
                .map_err(session_commit_error)?;
            let Some((queue, state)) = queue.zip(state) else {
                // Nothing is queued, so nothing else asks: the blob must not leave either.
                return self.in_use_in(transaction, content.used());
            };
            let entry = Entry {
                admission: content.admission(),
                text: content.text_bytes(),
            };
            let sealed = SealedBlob {
                bytes: &blob,
                state,
            };
            written = self
                .enqueue_in(
                    transaction,
                    content.used(),
                    device,
                    queue,
                    entry,
                    sealed,
                    now,
                )
                .map_err(|error| {
                    history_failed = error.history();
                    error.into_store()
                })?;
            if let Some((address, of)) = &silent {
                make_due_in(transaction, address, Some(*of), now)?;
            }
            Ok(())
        });
        // The write of the row is final only now: a row of a transaction that rolled back is not.
        if let Some(error) = history_failed {
            return Err(SdkError::HistoryWrite(error));
        }
        committed.map_err(refusal_of)?;
        if let (Some(index), Some(queue)) = (written, queue) {
            queue.row_written(index);
        }
        blocked.map_or(Ok(blob), Err)
    }
}

#[cfg(test)]
mod tests;
