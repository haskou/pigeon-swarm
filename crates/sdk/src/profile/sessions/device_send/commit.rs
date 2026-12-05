// SPDX-License-Identifier: AGPL-3.0-only
//! The commit of a send (ADR 0011 section 2.6, R4 and point 6.5): the session
//! row is written in the transaction that checks the stored contact against the
//! record the holder of the device id was read from, so a revocation that
//! another task stored after that read stops the blob.
//!
//! [`ensure_holder`] checks the holder on the contact the commit compares
//! against: a send that waits for a bundle can meet a revocation that lands
//! during the wait, and the contact it stores afterwards already carries it, so
//! a compare-and-swap alone would pass. [`pin_holder`] keeps the holder the
//! same in every round: when the list that won the swap gives the id to another
//! key, the retry must not follow it, and the caller decides what to send to a
//! new holder. The same transaction reads the trust record again (spec section
//! 3.2, `trust.rs`): an identity change marked while the message was sealed
//! blocks a verified contact. A blob whose commit fails is dropped with nothing
//! written, and the caller reads again (`SWAP_ROUNDS` rounds).
//!
//! A send that is to be kept (`queue.rs`) writes its copy in the same
//! transaction as the session row: the blob is the only copy once the ratchet
//! moved, so the step and the copy are stored together or not at all, and a
//! cap of the outbox that is reached there rolls both back.

use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::{error::DirectoryError, identity_records::device_list::RemoteDevice};
use pigeon_store::sessions::SessionRows;

use super::{
    Profile, before_send_commit,
    queue::{QueueCopy, refusal_of},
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
    /// the caller then fails to send is sent again by the drain.
    pub(super) fn seal_and_commit(
        &self,
        conversation: &mut OutboundConversation,
        content: &SendContent<'_>,
        own_records: &PublishedRecords,
        target: DeviceAndBasis<'_>,
        queue: Option<&QueueCopy>,
    ) -> Result<Vec<u8>, SdkError> {
        let DeviceAndBasis { basis, device } = target;
        ensure_holder(basis, device)?;
        // Before the seal: a clock that cannot stamp the copy refuses the send
        // before the ratchet moves.
        let enqueued_at = queue.map(|_| self.outbox_now()).transpose()?.unwrap_or(0);
        let blob = self.seal_content(conversation, content, own_records, target)?;
        before_send_commit();
        let mut blocked = None;
        self.commit_on_unchanged_contact(basis, |transaction| {
            if let Err(block) = send_gate_in(transaction, basis.contact.account_id_crypto())? {
                // Nothing of the send is stored: the session step stays out.
                blocked = Some(block);
                return Ok(());
            }
            conversation
                .commit(&mut SessionRows::new(transaction))
                .map_err(session_commit_error)?;
            match queue {
                Some(queue) => self.enqueue_in(transaction, device, queue, &blob, enqueued_at),
                None => Ok(()),
            }
        })
        .map_err(refusal_of)?;
        blocked.map_or(Ok(blob), Err)
    }
}

#[cfg(test)]
mod tests;
