// SPDX-License-Identifier: AGPL-3.0-only
//! When a message of a held contact waits for a fetch of that contact's list (ADR 0002 section
//! 2.10, R7 receive side).
//!
//! A message names its sender only when a list a node served in this open recorded the device
//! it opened on (`pigeon_core::send::fetched_lists`). After a lock nothing was fetched yet, so
//! the receiver fetches the list of the contact once per contact per open, and opens the blob
//! once more. The trigger is the open itself, never the claim of the envelope: only a message
//! that decrypted on the stored session of a device of an accepted correspondent, or whose
//! first-message binding named such a device, asks for the fetch, and it is refused before
//! anything is stored (`Failure::ListDue`). A claim alone, a blob that does not open and a
//! stranger ask for nothing. An inbox that is not read by a receiver with a directory never
//! asks, so every other open stays as it was.

use pigeon_crypto::identity_records::device_list::RemoteDevice;

use super::{ProfileInbox, ReceiveError};

impl ProfileInbox<'_> {
    /// Whether an open that authenticated `holder` must wait for the list of its account:
    /// this inbox asks for contact lists, no list of this open confirmed `holder`, this open
    /// did not try the fetch for the account yet, and the account is an accepted correspondent
    /// (a sender of a message request is no held contact: it gets no signal from a fetch, as it
    /// gets no acknowledgement). The one place of the rule; the callers refuse
    /// with `Failure::ListDue`.
    ///
    /// # Errors
    /// [`ReceiveError::Store`] when the correspondents cannot be read.
    pub(super) fn list_due(&self, holder: &RemoteDevice) -> Result<bool, ReceiveError> {
        let lists = &self.profile.lists_fetched;
        if !self.asks_for_contact_lists
            || lists.confirm(holder).is_some()
            || lists.receive_fetch_tried(holder.account_id())
        {
            return Ok(false);
        }
        Ok(self
            .profile
            .is_accepted_correspondent(holder.account_id())?)
    }
}
