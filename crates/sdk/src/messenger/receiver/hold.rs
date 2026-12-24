// SPDX-License-Identifier: AGPL-3.0-only
//! The messages of held contacts that wait at the node for the list of their sender (ADR 0002
//! section 2.10, R7 receive side; the decision is `pigeon_core::send::list_hold`).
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
    cursor::{Digest, SourceCursor},
};
use crate::{
    error::{SdkError, TransportError},
    port::{IntroNode, OwnMailboxNode},
};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Fetches the list of `contact` on the class N directory connection when that is due, and says
    /// whether the message that waits for it is opened now: a node answered, or the hold is over.
    /// `false` without a directory connection that fetches, and then nothing was asked.
    pub(super) async fn fetch_due_list(&mut self, contact: &AccountId) -> bool {
        let Some(learner) = self
            .directory
            .as_mut()
            .and_then(|directory| directory.contacts())
        else {
            return false;
        };
        let profile = self.profile;
        if !matches!(profile.contact_list_step(contact), Ok(ListStep::Fetch)) {
            return !waits(profile, contact);
        }
        // The error of a fetch that is cut here is not known.
        self.list_error = None;
        if profile
            .contact_list_fetch_starts(contact, self.clock.as_ref())
            .is_err()
        {
            return false;
        }
        match learner.learn_contact_list(profile, contact).await {
            Err(SdkError::Transport(error)) => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "no node answered for the list of a contact; its message waits at the node"
                );
                self.list_error = Some(error);
                !waits(profile, contact)
            }
            answered => {
                if let Err(error) = answered {
                    tracing::debug!(
                        error = &error as &dyn std::error::Error,
                        "the list of a contact was not kept; its message stays unnamed"
                    );
                }
                profile.contact_list_answered(contact);
                true
            }
        }
    }

    /// Whether the blob `digest` of `source` is held and nothing is due for it yet.
    pub(super) fn is_waiting(&mut self, source: BlobSource, digest: &Digest) -> bool {
        let profile = self.profile;
        self.cursor_mut(source)
            .held_for(digest)
            .is_some_and(|contact| waits(profile, contact))
    }

    /// Whether a blob of either source is held.
    pub(super) fn holds_a_message(&self) -> bool {
        self.held_contacts().next().is_some()
    }

    /// How long the receiver may wait before the next step of a held blob is due; `None` when none
    /// is held. A source whose last read failed is read again after `interval` at the earliest: its
    /// node does not answer, so a step that is due would only ask it without a pause.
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
            .map(|step| match step {
                ListStep::Hold { wait_ms } => Duration::from_millis(wait_ms),
                ListStep::Fetch | ListStep::Open => Duration::ZERO,
            })
            .min()
    }

    /// The error of a receive that ends while a blob is held: the one of the last fetch, or a
    /// timeout when the receive cut that fetch. `None` when no blob is held.
    pub(super) fn held_error(&self) -> Option<TransportError> {
        self.holds_a_message()
            .then(|| self.list_error.clone().unwrap_or(TransportError::TimedOut))
    }

    fn held_contacts(&self) -> impl Iterator<Item = &AccountId> {
        self.mailbox_cursor
            .held_accounts()
            .chain(self.intro_cursor.held_accounts())
    }
}

/// Whether a message of `contact` stays unopened now. A clock that cannot be read holds nothing
/// back here: the open refuses the message and keeps the blob.
fn waits(profile: &crate::profile::Profile, contact: &AccountId) -> bool {
    matches!(
        profile.contact_list_step(contact),
        Ok(ListStep::Hold { .. })
    )
}
