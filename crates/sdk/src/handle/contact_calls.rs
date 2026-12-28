// SPDX-License-Identifier: AGPL-3.0-only
//! The call of the handle that deletes a contact: it queues the command of the same name.

use std::future::Future;

use super::{Handle, HandleError, command::Command, wire::Slot};
use crate::identifiers::AccountId;

impl Handle {
    /// Deletes the contact `account` from this profile, in one transaction: its contact record,
    /// its sessions with every device, its device notices, its cached public profile (name, bio
    /// and avatar), its correspondent record, its trust record, the write grants received from
    /// it, its fan-out record, every queued copy for it (each ends as dropped, with the contact
    /// gone as the reason), every unsent text for it and the local chat history of the
    /// conversation. What it keeps is a tombstone: the version floors of its records, its revoked
    /// device keys and the checkpoint floor. The account added again, by the user or by a first
    /// message of it, is checked against the tombstone (ADR 0011 section 2.6.7) and brings back none
    /// of what this call removed. A later message of this account on the old session does not open
    /// here. Its sender seals the text again on a new session after the re-seal wait, and it then
    /// appears as a message request, unless this device refuses strangers.
    ///
    /// What stays out of reach of this call: the write grant the contact holds at the node of the
    /// user, which stays valid until the write key is rotated (blocking the account rotates it);
    /// the copies on the other devices of the user, which delete their own; and the replay
    /// protection of earlier messages (seen base keys, used prekey ids and seen message ids),
    /// which expires on its own.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with [`SdkError::UnknownContact`] when the profile
    /// holds no contact for `account` (it was never added or is deleted already), and
    /// [`HandleError::Sdk`] with the store error for a record of the account that does not read
    /// back or a store failure. No row is changed then.
    ///
    /// [`SdkError::UnknownContact`]: crate::error::SdkError::UnknownContact
    pub fn delete_contact(
        &self,
        account: &AccountId,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::DeleteContact {
            account: Slot::new(*account),
            reply,
        })
    }
}
