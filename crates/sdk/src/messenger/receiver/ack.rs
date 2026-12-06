// SPDX-License-Identifier: AGPL-3.0-only
//! The acknowledgement of a delivered text, on the receive side
//! (`profile/sessions/delivery_ack.rs` holds the rules): the receiver hands
//! the token to its class N directory connection, which seals and queues the
//! acknowledgement-only copy, then holds the address of that copy back by the
//! jittered first delay of the outbox (ADR 0013 row 36), so the drain of the
//! messenger does not send it at the moment the text was read.

use super::Receiver;
use crate::{
    messenger::timestamp_ms,
    port::{IntroNode, OwnMailboxNode},
    profile::AckDue,
};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Queues the acknowledgement `due` for the network of the mailbox this
    /// receiver reads, and holds its address back. Without a directory
    /// connection nothing is acknowledged, as an answer is not sent then.
    pub(super) async fn queue_ack(&mut self, due: AckDue) {
        let Some(queuer) = self
            .directory
            .as_mut()
            .and_then(|directory| directory.acks())
        else {
            return;
        };
        let Some(address) = queuer
            .queue_ack(
                self.profile,
                self.account.as_ref(),
                &self.clock,
                due,
                self.mailbox.network(),
            )
            .await
        else {
            return;
        };
        let settings = self.profile.outbox_settings();
        let wait = settings.next_attempt(0, |bound| {
            self.profile.outbox_retry_jitter(bound, self.clock.as_ref())
        });
        let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        // A clock that cannot be read sets no wait: the copy goes with the
        // next drain that can read it.
        let Ok(now_ms) = timestamp_ms(self.clock.as_ref()) else {
            return;
        };
        self.pacing
            .hold_until(address.as_str(), now_ms.saturating_add(wait_ms));
    }
}
