// SPDX-License-Identifier: AGPL-3.0-only
//! The acknowledgement of a delivered text, on the receive side
//! (`profile/sessions/delivery_ack.rs` holds the rules): the receiver hands
//! the token to its class N directory connection, which seals and queues the
//! acknowledgement-only copy, then holds the address of that copy back by the
//! jittered first delay of the outbox (ADR 0013 row 36), so the drain of the
//! messenger does not send it at the moment the text was read. No acknowledgement is queued
//! while the grant of the sender is withheld: it names the own class U node of split roles, or it
//! was refused in this open of the profile (ADR 0021 section 2.6.2, rule 11). It is owed in the
//! store before the first wait for it (`after_open`).

use pigeon_crypto::account::AccountId;
use pigeon_store::received_grants::ReceivedGrant;

use super::{Receiver, after_open::Desk};
use crate::{
    messenger::timestamp_ms,
    port::{IntroNode, OwnMailboxNode},
    profile::AckDue,
};

impl<N: OwnMailboxNode, I: IntroNode> Receiver<'_, N, I> {
    /// Settles what is owed (`Desk::settle_owed`). While a work has the directory connection, the
    /// settle of one account waits behind it, and the one of all accounts is left to a later drain.
    pub(in crate::messenger) async fn settle_owed_acks(&mut self, only: Option<&AccountId>) {
        if !self.after_open.is_busy() {
            let mut desk = self.desk();
            // No work holds a request here, so one that is out belongs to a call of any age.
            desk.forgets_request();
            desk.settle_owed(only).await;
        } else if let Some(account) = only {
            self.after_open.queue_settle_of(*account);
        } else {
            self.after_open.owed_settled = false;
        }
    }

    /// The settle of a drain of the outbox: at the first drain of this receiver and at each one
    /// that ended a queued copy, which also frees room in the outbox.
    pub(in crate::messenger) async fn settle_owed_after_drain(&mut self, ended_a_copy: bool) {
        if !self.after_open.owed_settled || ended_a_copy {
            self.settle_owed_acks(None).await;
        }
    }
}

impl<I: IntroNode> Desk<'_, '_, I> {
    /// Queues the acknowledgements that are owed for the texts of the network this receiver reads
    /// (`Profile::owed_acks_of`): those of `only` when given, else of every accepted correspondent
    /// that holds a contact, in the order of the listing the grants use, listed one account at a
    /// time. An acknowledgement that cannot be queued now (no grant, a cap full) stays owed for the
    /// next trigger, and one of another network for a receiver of that network.
    ///
    /// A settle that does not end, because the handle closes or its poll is dropped between two
    /// rows, leaves the rest owed and `AfterOpen::owed_settled` unset, so the next drain settles
    /// it.
    pub(super) async fn settle_owed(&mut self, only: Option<&AccountId>) {
        let settled = std::mem::replace(&mut self.work.owed_settled, false);
        let mut accounts = self.closing.rows();
        for account in self.profile.accounts_for_owed_acks(only) {
            if accounts.stops().await {
                return;
            }
            let mut entries = self.closing.rows();
            for due in self.profile.owed_acks_of(&account, self.used.as_proto()) {
                if entries.stops().await {
                    return;
                }
                // Boxed: the queue holds a seal of the send path.
                Box::pin(self.queue_ack(&due)).await;
            }
        }
        self.work.owed_settled = settled || only.is_none();
    }

    /// Queues the acknowledgement `due` for the network of the mailbox this receiver reads, and
    /// holds its address back by the first delay of the outbox. Without a directory connection
    /// nothing is acknowledged.
    pub(super) async fn queue_ack(&mut self, due: &AckDue) {
        // A grant that names the own class U node of split roles is no grant for a `Put`
        // (ADR 0021 sections 2.13.1, Q3, and 2.16.1, item 1), and neither is one that was refused
        // in this open (section 2.6.2, rule 11): no copy is queued that could never go, and the
        // acknowledgement stays owed like one with no grant.
        let withheld = matches!(
            self.profile.held_grant(due.sender(), self.used.as_proto()),
            Ok(Some(grant)) if self.withholds_put_with(&grant)
        );
        if withheld {
            return;
        }
        let Some(queuer) = self
            .directory
            .as_mut()
            .and_then(|directory| directory.acks())
        else {
            return;
        };
        let copy = queuer.queue_ack(self.profile, self.account, self.clock, due, self.used);
        let Some(address) = copy.await else {
            return;
        };
        let wait_ms = self.profile.outbox_wait_ms(0, self.clock.as_ref());
        // A clock that cannot be read sets no wait: the copy goes with the
        // next drain that can read it.
        let Ok(now_ms) = timestamp_ms(self.clock.as_ref()) else {
            return;
        };
        self.pacing.hold_until(
            address.as_str(),
            self.used.as_proto(),
            now_ms.saturating_add(wait_ms),
        );
    }

    /// [`Receiver::withholds_put_with`].
    fn withholds_put_with(&self, grant: &ReceivedGrant) -> bool {
        super::withholds_put_with(self.pacing, self.class_u_node, grant)
    }
}
