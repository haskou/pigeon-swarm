// SPDX-License-Identifier: AGPL-3.0-only
//! The reads of the owned handle: an outcome given to a caller whose future may be dropped before it
//! reads the answer (ADR 0028 section 2.9, "Caller cancels").
//!
//! [`Receiver::poll`] delivers an outcome and confirms its blob at the next poll, which says "the
//! caller has it". A handle cannot say that: the caller may leave after the owner thread sent the
//! answer. So the owner reads with [`Receiver::poll_handing`] and [`Receiver::receive_handing`],
//! which keep the blob unconfirmed and return a [`Handout`]; the caller's side then says
//! [`Receiver::acknowledge`] when it read the answer, or [`Receiver::give_back`] with the outcome
//! when it never did, which parks it for the next round. A confirm is due only after the
//! acknowledge, so a message that no caller took is never deleted from the node.

use std::time::Duration;

use pigeon_core::payload::BlobSource;

use super::{Opened, Receiver, Take, cursor::Digest};
use crate::{
    error::SdkError,
    linking::InboxOutcome,
    port::{IntroNode, OwnMailboxNode},
};

/// The name of an outcome that was handed to a caller and is not yet acknowledged. No `Clone`: one
/// outcome is acknowledged or given back once.
pub(crate) struct Handout {
    source: BlobSource,
    digest: Digest,
}

#[cfg(test)]
impl Handout {
    /// The name of a blob that no receiver holds: for the tests of what carries a handout.
    pub(crate) const fn naming_a_blob_for_tests(source: BlobSource, digest: Digest) -> Self {
        Self { source, digest }
    }
}

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// As [`Receiver::poll`], with the outcome handed out instead of delivered.
    ///
    /// # Errors
    /// As [`Receiver::poll`].
    pub(crate) async fn poll_handing(
        &mut self,
    ) -> Result<Option<(InboxOutcome, Handout)>, SdkError> {
        let taken = self.poll_taking(Take::Everything).await?;
        Ok(taken.map(|opened| self.hand_out(opened)))
    }

    /// As [`Receiver::receive`], with the outcome handed out instead of delivered.
    ///
    /// # Errors
    /// As [`Receiver::receive`].
    pub(crate) async fn receive_handing(
        &mut self,
        timeout: Duration,
        interval: Duration,
    ) -> Result<(InboxOutcome, Handout), SdkError> {
        let taken = self
            .receive_taking(Take::Everything, timeout, interval)
            .await?;
        Ok(self.hand_out(taken))
    }

    /// The oldest outcome that an earlier read opened and nobody took, handed out: what a read that
    /// was cut short left behind. No read, no await.
    pub(crate) fn take_parked_handing(&mut self) -> Option<(InboxOutcome, Handout)> {
        let opened = self.take_parked(Take::Everything)?;
        Some(self.hand_out(opened))
    }

    /// The caller has the outcome of `handout`: its confirm waits for the next poll, as for a
    /// delivered one.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the ticket is spent: no `Clone`, so an outcome is acknowledged once"
    )]
    pub(crate) fn acknowledge(&mut self, handout: Handout) {
        self.cursor_mut(handout.source).acknowledge(handout.digest);
    }

    /// The caller never took the outcome of `handout`: it is parked again, ahead of every other
    /// one, and no confirm is due for it.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the ticket is spent: no `Clone`, so an outcome is given back once"
    )]
    pub(crate) fn give_back(&mut self, handout: Handout, outcome: InboxOutcome) {
        self.cursor_mut(handout.source).unhand(&handout.digest);
        self.opened_early.push_front(Opened {
            outcome,
            source: handout.source,
            digest: handout.digest,
        });
    }

    fn hand_out(&mut self, opened: Opened) -> (InboxOutcome, Handout) {
        self.cursor_mut(opened.source).hand_out(opened.digest);
        let handout = Handout {
            source: opened.source,
            digest: opened.digest,
        };
        (opened.outcome, handout)
    }
}
