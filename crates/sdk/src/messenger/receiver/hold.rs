// SPDX-License-Identifier: AGPL-3.0-only
//! The messages that wait at the node for a list: those of held contacts for the list of their
//! sender (ADR 0002 section 2.10, R7 receive side; the decision is `pigeon_core::send::list_hold`),
//! and those of a sibling for the own list. The fetches are works of `after_open`.
//!
//! - A round fetches the lists that are due, one after the other, until one fetch has no answer;
//!   the other messages of that round are held untried.
//! - A held blob is not opened again before its next step is due, so it costs one open per try.
//! - No notice of the node announces that a hold may go on, so the wait of the receiver between
//!   two rounds ends when the next step of a held blob is due ([`Receiver::held_wait`]).
//! - A round that leaves a blob held has not handled every blob: it is no proof for what waits for
//!   that (the wipe of retired prekeys, the sweep of the seen ids), but a wipe that an earlier read
//!   to the end allowed can still run in it.

use std::time::Duration;

use pigeon_core::{payload::BlobSource, send::list_hold::ListStep};
use pigeon_crypto::account::AccountId;

use super::{
    Receiver,
    after_open::Desk,
    cursor::{Digest, SourceCursor},
};
use crate::{
    error::{SdkError, TransportError},
    port::{IntroNode, OwnMailboxNode},
};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Whether the message of `contact` that waits for its list is opened now: a node answered, or
    /// the hold is over. A fetch that is due is asked for, and waited for a short time. `false`
    /// without a directory connection that fetches, and then nothing is asked.
    pub(super) async fn fetch_due_list(&mut self, contact: &AccountId) -> bool {
        let directory = self.directory.as_mut();
        if directory.is_none_or(|directory| directory.contacts().is_none()) {
            return false;
        }
        let is_due = matches!(self.profile.contact_list_step(contact), Ok(ListStep::Fetch));
        if is_due && self.after_open.wanted.is_none() {
            self.after_open.wanted = Some(*contact);
            self.wait_for_work(true).await;
        }
        matches!(self.profile.contact_list_step(contact), Ok(ListStep::Open))
    }

    /// Whether a message of `contact` stays unopened now: nothing is due for it, or its fetch waits
    /// for another work. A clock that cannot be read holds nothing back here: the open refuses the
    /// message and keeps the blob.
    fn awaits_list_of(&self, contact: &AccountId) -> bool {
        match self.profile.contact_list_step(contact) {
            Ok(ListStep::Hold { .. }) => true,
            Ok(ListStep::Fetch) => self.after_open.wanted.is_some(),
            Ok(ListStep::Open) | Err(_) => false,
        }
    }

    /// The own list for a message of a sibling that the held list does not name. It is asked for
    /// once in an open, and the first message that needs it waits for it for a short time.
    pub(super) async fn learn_own_list(&mut self) -> OwnList {
        if !self.desk().can_fetch_own_list() {
            return OwnList::NotLearned;
        }
        if !self.after_open.own_list_wanted {
            self.after_open.own_list_wanted = true;
            self.wait_for_work(true).await;
        }
        if self.after_open.own_list_wanted {
            OwnList::Awaited
        } else if self.after_open.own_list_learned {
            OwnList::Learned
        } else {
            OwnList::NotLearned
        }
    }

    /// Whether the blob `digest` of `source` is held and nothing is due for it yet.
    pub(super) fn is_waiting(&mut self, source: BlobSource, digest: &Digest) -> bool {
        let contact = self.cursor_mut(source).held_for(digest).copied();
        contact.is_some_and(|contact| self.awaits_list_of(&contact))
    }

    /// Whether a blob of either source is held.
    pub(super) fn holds_a_message(&self) -> bool {
        self.held_contacts().next().is_some()
    }

    /// How long the receiver may wait before the next step of a held blob is due; `None` when none
    /// is held, or when the step is a fetch that another work keeps back, whose end starts a round.
    /// A source whose last read failed is read again after `interval` at the earliest: its node
    /// does not answer, so a step that is due would only ask it without a pause.
    pub(super) fn held_wait(&self, interval: Duration) -> Option<Duration> {
        let sources = [
            (&self.mailbox_cursor, self.last_mailbox_error()),
            (&self.intro_cursor, self.last_intro_error()),
        ];
        sources
            .into_iter()
            .filter_map(|(cursor, failed)| {
                let due = self.next_step(cursor)?;
                Some(failed.map_or(due, |_| due.max(interval)))
            })
            .min()
    }

    /// How long until the next step of a held blob of `cursor` is due.
    fn next_step(&self, cursor: &SourceCursor) -> Option<Duration> {
        cursor
            .held_accounts()
            .filter_map(|contact| self.profile.contact_list_step(contact).ok())
            .filter_map(|step| match step {
                ListStep::Hold { wait_ms } => Some(Duration::from_millis(wait_ms)),
                ListStep::Fetch => (!self.after_open.is_busy()).then_some(Duration::ZERO),
                ListStep::Open => Some(Duration::ZERO),
            })
            .min()
    }

    /// The error of a receive that ends while a blob is held: the one of the last fetch, or a
    /// timeout when the receive cut that fetch. `None` when no blob is held.
    pub(super) fn held_error(&self) -> Option<TransportError> {
        self.holds_a_message().then(|| {
            let failed = self.after_open.list_error.clone();
            failed.unwrap_or(TransportError::TimedOut)
        })
    }

    fn held_contacts(&self) -> impl Iterator<Item = &AccountId> {
        self.mailbox_cursor
            .held_accounts()
            .chain(self.intro_cursor.held_accounts())
    }
}

/// What became of the own list that a message waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OwnList {
    /// It was served and observed: the message is worth opening again.
    Learned,
    /// It is not fetched any more in this open.
    NotLearned,
    /// The fetch has no end yet.
    Awaited,
}

impl<I: IntroNode> Desk<'_, '_, I> {
    /// Begins the fetch of the wanted list, when it still is due: it may have waited for another
    /// work, while the contact was deleted or another receiver asked for its list.
    pub(super) fn begins_contact_list(&mut self) -> bool {
        let Some(contact) = self.work.wanted.take() else {
            return false;
        };
        let Some(fetch) = self.profile.contact_list_fetch(contact) else {
            return false;
        };
        // The error of a fetch that is out is not known.
        self.work.list_error = None;
        self.work.list = Some(fetch);
        true
    }

    pub(super) async fn fetch_contact_list(&mut self) {
        let learner = self
            .directory
            .as_mut()
            .and_then(|directory| directory.contacts());
        let (Some(fetch), Some(learner)) = (&self.work.list, learner) else {
            self.work.list = None;
            return;
        };
        if !fetch.is_out() {
            // Deleted, or its list came another way: the answer would say nothing about it.
            self.work.list = None;
            self.forgets_request();
            return;
        }
        let contact = *fetch.account();
        match learner.learn_contact_list(self.profile, &contact).await {
            Err(SdkError::Transport(error)) => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "no node answered for the list of a contact; its message waits at the node"
                );
                self.contact_list_failed(error);
            }
            answered => {
                if let Err(error) = answered {
                    tracing::debug!(
                        error = &error as &dyn std::error::Error,
                        "the list of a contact was not kept; its message stays unnamed"
                    );
                }
                if let Some(fetch) = self.work.list.take() {
                    fetch.answered();
                }
            }
        }
    }

    pub(super) fn contact_list_failed(&mut self, error: TransportError) {
        if let Some(fetch) = self.work.list.take() {
            fetch.failed(self.clock.as_ref());
        }
        self.work.list_error = Some(error);
    }

    pub(super) fn can_fetch_own_list(&self) -> bool {
        self.directory.is_some() && self.profile.own_list_fetch_is_left()
    }

    /// The one fetch of the own list of this open, as a learning exit. The try is spent when it
    /// ended: spent before, a message that waits for a cut one would be refused for good and
    /// deleted.
    pub(super) async fn fetch_own_list(&mut self) {
        let learned = match self.directory.as_mut() {
            Some(directory) => directory
                .learn_own_list(self.profile, self.account.account())
                .await
                .is_ok(),
            None => false,
        };
        self.own_list_ended(learned);
    }

    pub(super) fn own_list_ended(&mut self, learned: bool) {
        self.profile.own_list_fetch_ended();
        self.work.own_list_wanted = false;
        self.work.own_list_learned = learned;
    }
}
