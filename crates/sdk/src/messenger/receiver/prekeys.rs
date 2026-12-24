// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey step of a receiver, once every 24 hours from its opening on, in a
//! round of [`Receiver::poll`] that tried both sources and handed out no blob
//! (ADR 0014 section 2.6.1), whatever the reads came to. It runs on the class N
//! connection of the intro node, never on the class U connection of the own
//! mailbox or on another node: the static prekey step (spec 3.2.1 rows P1 to
//! P4), the refill of the one-time prekeys, then the custody of the published
//! ones (a node silent for 30 days has its keys stamped). It wipes nothing: the
//! two wipes of the retired keys are the profile's (`profile::prekeys`), and
//! the one after the reads comes before this step. An error never fails the
//! poll: it is logged without a key, and the step of the next day tries again.

use pigeon_core::schedule::period_elapsed;
use pigeon_platform::error_chain::chain_text;

use super::{DAILY, Receiver, seconds_on};
use crate::port::{IntroNode, OwnMailboxNode};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Settles a step that was cut while its bundle was on its way, then runs the step of the day
    /// if it did not run yet. Its time is noted before the first request.
    pub(super) async fn keep_prekeys_after_reads(&mut self) {
        self.profile.settle_cut_step();
        let now = seconds_on(self.profile);
        if !period_elapsed(self.prekeys_kept_at, now, DAILY) {
            return;
        }
        self.prekeys_kept_at = Some(now);
        let reached = self.keep_on_directory().await;
        if let Err(error) = self
            .profile
            .settle_prekey_custody(self.mailbox.network(), reached)
        {
            tracing::warn!(error = %chain_text(&error), "the custody of the published one-time prekeys was not settled");
        }
    }

    /// The prekey step on the class N connection (`keep_prekeys`);
    /// whether the refill handed a batch to the node.
    async fn keep_on_directory(&mut self) -> bool {
        let network = self.mailbox.network();
        let Some(upkeep) = self
            .directory
            .as_mut()
            .and_then(|directory| directory.prekeys())
        else {
            return false;
        };
        upkeep.keep_prekeys(self.profile, network).await.reached
    }
}
