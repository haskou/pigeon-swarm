// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey step of a receiver: once per receiver, which is once per open of a
//! network, after both sources were read (ADR 0014 section 2.6.1).
//!
//! On the class N connection of the intro node (never on the class U connection
//! of the own mailbox, never on another node) it runs the static prekey step
//! (spec 3.2.1 rows P1 to P5), then refills the one-time prekeys, and then
//! settles the custody of the retired keys: a node that gave no answer for 30
//! days has its keys stamped and the retired keys whose 30 days are over are
//! wiped. The wipes come after the reads, so a first message queued for a key
//! that is about to be wiped opens first.
//!
//! The step never fails the poll: an error is logged without a key and the next
//! open tries again.

use pigeon_platform::error_chain::chain_text;

use super::Receiver;
use crate::port::{IntroNode, OwnMailboxNode};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Runs the prekey step if it did not run yet.
    pub(super) async fn keep_prekeys_after_reads(&mut self) {
        if std::mem::replace(&mut self.prekeys_kept, true) {
            return;
        }
        let reached = self.keep_on_directory().await;
        if let Err(error) = self
            .profile
            .settle_prekey_custody(self.mailbox.network(), reached)
        {
            tracing::warn!(error = %chain_text(&error), "the custody of the retired one-time prekeys was not settled");
        }
    }

    /// The static prekey step, then the refill, on the class N connection;
    /// whether the refill handed a batch to the node.
    async fn keep_on_directory(&mut self) -> bool {
        let network = self.mailbox.network();
        let Some(directory) = self.directory.as_mut() else {
            return false;
        };
        if let Err(error) = directory.keep_static_prekeys(self.profile).await {
            tracing::warn!(error = %chain_text(&error), "the static prekeys of this open were not kept");
        }
        let attempt = directory.refill_prekeys(self.profile, network).await;
        if let Err(error) = attempt.result {
            tracing::warn!(error = %chain_text(&error), "the one-time prekeys of this open were not refilled");
        }
        attempt.reached
    }
}
