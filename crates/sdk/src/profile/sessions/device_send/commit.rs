// SPDX-License-Identifier: AGPL-3.0-only
//! The commit of a send (ADR 0011 section 2.6, R4 and point 6.5): the
//! session row is written in the transaction that checks the stored contact
//! against the record the holder of the device id was read from, so a revocation
//! that another handle stored after that read stops the blob.
//!
//! Two rules, one for each gap a revocation can use:
//!
//! - **The holder is checked on the contact the commit compares against.** A
//!   send that waits for a bundle can meet a revocation that lands during the
//!   wait; the contact it stores afterwards already carries it, so a
//!   compare-and-swap against that very contact would pass. [`ensure_holder`]
//!   asks that the device the session is for still is the active holder of its
//!   id in that contact.
//! - **The holder is the same in every round** ([`pin_holder`]). A round that
//!   loses the swap reads the contact again; when the list that won gives the
//!   id to another key, the retry of the same call must not follow it. The
//!   caller decides what to send to a new holder with a call of its own.
//!
//! A blob whose commit fails is dropped, with nothing written, and the caller
//! reads again (`SEND_ATTEMPTS` rounds).
//!
//! The same transaction reads the trust record of the contact again (spec
//! section 3.2, `trust.rs`): an identity change marked while the message was
//! sealed blocks a verified contact here, and the blob is dropped with no
//! session step stored.

use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::{error::DirectoryError, identity_records::device_list::RemoteDevice};
use pigeon_store::sessions::SessionRows;

use super::{Profile, SendingDevice, before_send_commit};
use crate::{
    error::SdkError,
    profile::{
        devices::grants::send::SendContent,
        directory::{holder::same_holder, stored_contacts::ReadContact, trust::send_gate_in},
        sessions::session_commit_error,
    },
};

/// Fixes the device a send is for at its first round, and refuses a later round
/// whose holder of the id is another key.
///
/// # Errors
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
/// (`StoredContact::ensure_holder`).
///
/// # Errors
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
    /// also checks the stored contact is still `basis`. The blob is returned only
    /// after the write succeeded: when the record or the contact moved the blob
    /// is dropped and the caller reads again.
    ///
    /// `device` is the key the session is for; it must still be the active
    /// holder of its id in `basis` (see the module documentation), and only
    /// then may a write grant go with `content` (`devices/grants/send.rs`).
    pub(super) fn seal_and_commit(
        &self,
        conversation: &mut OutboundConversation,
        content: &SendContent<'_>,
        sending: &SendingDevice<'_>,
        (basis, device): (&ReadContact, &RemoteDevice),
    ) -> Result<Vec<u8>, SdkError> {
        ensure_holder(basis, device)?;
        let blob = self.seal_content(conversation, content, sending, (basis, device))?;
        before_send_commit();
        let mut blocked = None;
        self.commit_on_unchanged_contact(basis, |transaction| {
            if let Err(block) = send_gate_in(transaction, basis.contact.account_id())? {
                // Nothing of the send is stored: the session step stays out.
                blocked = Some(block);
                return Ok(());
            }
            conversation
                .commit(&mut SessionRows::new(transaction))
                .map_err(session_commit_error)
        })?;
        blocked.map_or(Ok(blob), Err)
    }
}

#[cfg(test)]
mod tests;
