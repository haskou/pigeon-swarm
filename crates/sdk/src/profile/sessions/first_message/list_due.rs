// SPDX-License-Identifier: AGPL-3.0-only
//! When a message of a held contact waits for the list of that contact (ADR 0002 section 2.10, R7
//! receive side).
//!
//! A message names its sender only when a list a node served in this open recorded the device it
//! opened on (`pigeon_core::send::fetched_lists`). After a lock nothing was fetched yet, so the
//! receiver fetches the list of the contact and opens the blob once more; while no node answers
//! that fetch the blob stays at the node (`pigeon_core::send::list_hold` decides). The trigger is
//! the open itself, never the claim of the envelope: only a message that decrypted on the stored
//! session of a device of an accepted correspondent, or whose first-message binding named such a
//! device, waits, and it is refused before anything is stored (`Failure::ListDue`). A claim alone,
//! a blob that does not open and a stranger wait for nothing. An inbox that is not read by a
//! receiver with a directory never waits, so every other open stays as it was.

use pigeon_core::{error::CoreError, send::list_hold::ListStep};
use pigeon_crypto::{
    account::AccountId, clock::Clock, identity_records::device_list::RemoteDevice,
};

use super::{ProfileInbox, ReceiveError};
use crate::profile::Profile;

impl ProfileInbox<'_> {
    /// Whether an open that authenticated `holder` must wait for the list of its account: this
    /// inbox asks for contact lists, no list of this open confirmed `holder`, the fetch of the list
    /// is due or the message is held, and the account is an accepted correspondent (a sender of a
    /// message request is no held contact: it gets no signal from a fetch, as it gets no
    /// acknowledgement). The one place of the rule; the callers refuse with `Failure::ListDue`.
    ///
    /// # Errors
    /// [`ReceiveError::Store`] when the correspondents cannot be read, and [`ReceiveError::Core`]
    /// for a clock before 1970: the blob is kept.
    pub(super) fn list_due(&self, holder: &RemoteDevice) -> Result<bool, ReceiveError> {
        if !self.asks_for_contact_lists || self.profile.lists_fetched.confirm(holder).is_some() {
            return Ok(false);
        }
        let account = holder.account_id();
        Ok(self.profile.contact_list_step(account)? != ListStep::Open
            && self.profile.is_accepted_correspondent(account)?)
    }
}

impl Profile {
    /// What the receiver does now with a message of `account` that no list of this open confirms,
    /// on the wall clock of the profile.
    ///
    /// # Errors
    /// [`CoreError`] for a clock before 1970.
    pub(crate) fn contact_list_step(&self, account: &AccountId) -> Result<ListStep, CoreError> {
        Ok(self.lists_fetched.receive_step(
            account,
            self.clock_millis()?,
            self.outbox_settings().list_hold(),
        ))
    }

    /// A round of a receiver starts: it may fetch the lists that are due until one fetch has no
    /// answer.
    pub(crate) fn start_receive_round(&self) {
        self.lists_fetched.start_receive_round();
    }

    /// Marks that the fetch of the list of `account` that a message of it waits for starts now. The
    /// next one is due after the first wait of the outbox settings, jittered. Call it before the
    /// request, so a fetch that is cut counts as failed.
    ///
    /// # Errors
    /// [`CoreError`] for a clock before 1970: nothing is marked, so ask nothing.
    pub(crate) fn contact_list_fetch_starts(
        &self,
        account: &AccountId,
        clock: &dyn Clock,
    ) -> Result<(), CoreError> {
        let now_ms = self.clock_millis()?;
        let wait_ms = self.outbox_wait_ms(0, clock);
        self.lists_fetched
            .receive_fetch_starts(account, now_ms, wait_ms);
        Ok(())
    }

    /// Marks that a node answered the fetch of the list of `account`, whatever it said.
    pub(crate) fn contact_list_answered(&self, account: &AccountId) {
        self.lists_fetched.receive_fetch_answered(account);
    }
}
