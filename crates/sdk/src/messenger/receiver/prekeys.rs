// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey step of a receiver, once every 24 hours from its opening on, after a
//! round that tried both sources and handed out no blob (ADR 0014 section 2.6.1),
//! whatever the reads came to, or before the reads of a call when the calls of an
//! hour ended no round. It runs on the class N connection of the intro node,
//! never on the class U connection of the own mailbox or on another node: the static
//! prekey step (spec 3.2.1 rows P1 to P4), the refill of the one-time prekeys, then
//! the custody of the published ones (a node silent for 30 days has its keys
//! stamped). It wipes nothing: the two wipes of the retired keys are the profile's
//! (`profile::prekeys`), and the one after the reads comes before this step. An error
//! never fails the poll: it is logged without a key. The step is a work of
//! `after_open`, which goes on over the calls.

use std::time::Duration;

use pigeon_core::schedule::period_elapsed;
use pigeon_platform::error_chain::chain_text;

use super::{DAILY, Receiver, after_open::Desk, seconds_on};
use crate::{
    port::{IntroNode, OwnMailboxNode},
    profile::PrekeyStep,
};

/// The wait for the next prekey step after one that a node did not answer: 1 hour. The step makes
/// two requests at a silent node, and signs no new key while a batch has no answer, so trying again
/// costs little; a day is too long for a pair that is due.
pub(super) const PREKEY_RETRY: Duration = Duration::from_hours(1);

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Begins the step when it is due and waits for it for a short time. One that has no end yet is
    /// not begun twice.
    pub(super) async fn keep_prekeys_after_reads(&mut self) {
        if self.after_open.prekeys.is_some() {
            return;
        }
        // A step that was given up, or a receiver before this one, left its bundle on its way, and
        // nobody goes on with it.
        self.profile.settle_cut_step();
        let now = seconds_on(self.profile);
        let is_due = self
            .after_open
            .prekeys_kept
            .is_none_or(|(kept_at, wait)| period_elapsed(Some(kept_at), now, wait));
        if is_due {
            self.after_open.prekeys = Some(PrekeyStep::default());
            self.wait_for_work(false).await;
        }
    }
}

impl<I: IntroNode> Desk<'_, '_, I> {
    pub(super) async fn keep_prekeys(&mut self) {
        let upkeep = self
            .directory
            .as_mut()
            .and_then(|directory| directory.prekeys());
        if let (Some(upkeep), Some(step)) = (upkeep, &mut self.work.prekeys) {
            upkeep.keep_prekeys(self.profile, self.used, step).await;
        }
        self.prekeys_ended(false);
    }

    /// The step of the day ended; `gave_up` when its time was over.
    pub(super) fn prekeys_ended(&mut self, gave_up: bool) {
        let Some(step) = self.work.prekeys.take() else {
            return;
        };
        let settled = self
            .profile
            .settle_prekey_custody(self.used.as_proto(), step.reached());
        if let Err(error) = settled {
            tracing::warn!(error = %chain_text(&error), "the custody of the published one-time prekeys was not settled");
        }
        let wait = if gave_up || step.is_unanswered() {
            PREKEY_RETRY
        } else {
            DAILY
        };
        self.work.prekeys_kept = Some((seconds_on(self.profile), wait));
    }
}
