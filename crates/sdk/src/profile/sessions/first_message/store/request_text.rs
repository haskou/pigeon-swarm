// SPDX-License-Identifier: AGPL-3.0-only
//! The text of a message request, kept with its request in the transaction that made or reached
//! the request (ADR 0021 section 2.7, ADR 0028 section 2.10): the commit of a first message, or the
//! ratchet step of a later one. An account that is no correspondent has its texts there and
//! nowhere else, whatever list of this open names the device: none is handed out by the receive,
//! and none enters the chat history before the user accepts the request.
//!
//! The id of a text that is stored is added to the seen message ids as an owed one with the row, so
//! the acknowledgement that an acceptance sends covers stored texts only. A text over the bound of
//! its request is not stored and has no entry: it is acknowledged by nobody, and a new seal of it
//! is judged again.

use pigeon_core::inbox::OpenOutcome;
use pigeon_core::time::seconds_of;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_store::{
    database::Transaction,
    message_requests::{ArrivedText, keep_text_in},
};

use super::super::{ProfileInbox, ReceiveError};
use crate::profile::sessions::{owed_acks::ShownId, seen_verdict::SeenVerdict};

impl ProfileInbox<'_> {
    /// Keeps the text that `outcome` opened for the request of the account of `sender`, at the time
    /// `now_ms` of the verdict; its acknowledgement is owed in the network this inbox reads.
    /// `false` for a message with no text and for one whose `verdict` says that it is not new:
    /// nothing is written then.
    ///
    /// # Errors
    /// The store errors of a record that does not read back; [`ReceiveError::AlreadyShown`] for an
    /// id that the set holds after all, which the verdict of the same transaction excludes. The
    /// caller's transaction rolls back.
    pub(in super::super) fn keep_request_text_in(
        &self,
        transaction: &Transaction<'_>,
        sender: &RemoteDevice,
        outcome: &OpenOutcome,
        verdict: &SeenVerdict,
        now_ms: u64,
    ) -> Result<bool, ReceiveError> {
        let (Some(id), Some(sender_time_ms), SeenVerdict::Unseen) =
            (outcome.message_id(), outcome.sender_time_ms(), verdict)
        else {
            return Ok(false);
        };
        let arrived = ArrivedText {
            time_ms: now_ms,
            device_key_hash: &sender.key().device_address_hash(),
            device_id: sender.device_id(),
            text: &outcome.plaintext,
        };
        if keep_text_in(transaction, sender.account_id().as_bytes(), &arrived)? {
            let entry = ShownId::new(sender, *id, sender_time_ms, self.used.as_ref());
            let first_seen = seconds_of(now_ms);
            let held = self
                .profile
                .add_shown_id_in(transaction, &entry, first_seen)?;
            if held.is_some() {
                return Err(ReceiveError::AlreadyShown);
            }
        }
        #[cfg(test)]
        crate::profile::history::fault_hook::fail_when_armed()?;
        Ok(true)
    }
}
