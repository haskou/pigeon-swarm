// SPDX-License-Identifier: AGPL-3.0-only
//! The prekey step of a receiver: once per receiver, which is once per open of a
//! network, after both sources were read (ADR 0014 section 2.6.1).
//!
//! It refills the one-time prekeys on the class N connection of the intro node
//! (never on the class U connection of the own mailbox, never on another node),
//! and then settles the custody of the retired keys: a node that gave no answer
//! for 30 days has its keys stamped and the retired keys whose 30 days are over
//! are wiped. The wipe comes after the reads, so a first message queued for a
//! key that is about to be wiped opens first.
//!
//! The step never fails the poll: an error is logged without a key and the next
//! open tries again.

use super::Receiver;
use crate::port::{IntroNode, OwnMailboxNode};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Runs the prekey step if it did not run yet.
    pub(super) async fn keep_prekeys_after_reads(&mut self) {
        if std::mem::replace(&mut self.prekeys_kept, true) {
            return;
        }
        let network = self.mailbox.network();
        let mut reached = false;
        if let Some(directory) = self.directory.as_mut() {
            let attempt = directory.refill_prekeys(self.profile, network).await;
            reached = attempt.reached;
            if let Err(error) = attempt.result {
                tracing::warn!(%error, "the one-time prekeys of this open were not refilled");
            }
        }
        if let Err(error) = self.profile.settle_prekey_custody(network, reached) {
            tracing::warn!(%error, "the custody of the retired one-time prekeys was not settled");
        }
    }
}
