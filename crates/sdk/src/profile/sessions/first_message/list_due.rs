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

    /// The fetch of the list of `account` that a message of it waits for, which starts now and is
    /// out for as long as the value lives. Make it before the request.
    ///
    /// `None` when no fetch is due for `account`, when it is no accepted correspondent, and when
    /// the clock or the correspondents cannot be read: nothing is out, so ask nothing.
    pub(crate) fn contact_list_fetch(&self, account: AccountId) -> Option<ContactListFetch<'_>> {
        let is_due = matches!(self.contact_list_step(&account), Ok(ListStep::Fetch));
        if !is_due || !matches!(self.is_accepted_correspondent(&account), Ok(true)) {
            return None;
        }
        let now_ms = self.clock_millis().ok()?;
        self.lists_fetched.receive_fetch_starts(&account, now_ms);
        Some(ContactListFetch {
            profile: self,
            account,
        })
    }
}

/// The fetch of the list of a contact that a message waits for. While it lives no message of any
/// account is opened and no other list is fetched for one. A value that is dropped before its end
/// leaves the fetch as one that nobody made, never as one that failed.
pub(crate) struct ContactListFetch<'profile> {
    profile: &'profile Profile,
    account: AccountId,
}

impl ContactListFetch<'_> {
    pub(crate) const fn account(&self) -> &AccountId {
        &self.account
    }

    /// Whether an answer may still be used: not once the contact was deleted, or its list came
    /// another way.
    pub(crate) fn is_out(&self) -> bool {
        self.profile
            .lists_fetched
            .receive_fetch_is_out(&self.account)
    }

    /// A node answered, whatever it said.
    pub(crate) fn answered(self) {
        self.profile
            .lists_fetched
            .receive_fetch_answered(&self.account);
    }

    /// No node answered. The next fetch is due after the first wait of the outbox settings,
    /// jittered, which counts from now. A clock that gives no time makes it a fetch that nobody
    /// made.
    pub(crate) fn failed(self, clock: &dyn Clock) {
        if let Ok(now_ms) = self.profile.clock_millis() {
            let wait_ms = self.profile.outbox_wait_ms(0, clock);
            self.profile
                .lists_fetched
                .receive_fetch_failed(&self.account, now_ms, wait_ms);
        }
    }
}

impl Drop for ContactListFetch<'_> {
    fn drop(&mut self) {
        self.profile
            .lists_fetched
            .receive_fetch_dropped(&self.account);
    }
}
