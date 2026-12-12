// SPDX-License-Identifier: AGPL-3.0-only
//! `ReserveIntro`: the three-bucket limiter and the ticket (ADR 0021 section
//! 2.7). The only caller of the challenge book's `issue_intro_ticket`; see the
//! module documentation of [`super`] for why the ticket comes only after the
//! limiter.

use pigeon_proto::mailbox_v1::{IntroTicket, ReserveIntro};

use super::{IntroService, Requester, ReserveOutcome};
use crate::store::lock;

impl IntroService {
    /// `ReserveIntro`: a ticket for the queue of the named device, only when
    /// the node is its custodian and the intro limiter admits `requester`.
    pub fn reserve(&self, request: &ReserveIntro, requester: &Requester) -> ReserveOutcome {
        let queue = self
            .queue_keys
            .queue_key(&request.account_id, request.device_id);
        let now = self.now();
        let mut state = lock(&self.state);
        // The custodian lookup comes before the limiter, and both answers are
        // read before either refuses, so every refusal pays the lookup the
        // accepted request pays (ADR 0021 2.14). With the
        // limiter first, a limiter refusal was cheaper than an unserved
        // device by one lookup, and the response time told an exhausted
        // bucket from a device this node does not serve. The lookup stays
        // under the state lock, as in `ReadIntro`: a lookup made before the
        // lock would leave a revocation window up to the ticket. The order is
        // lookup, limiter, ticket, charge; the ticket still comes only after
        // the limiter said yes, and the charge only after the ticket.
        let owner = self.queue_owner(&state, &queue, &request.account_id, request.device_id);
        let admitted = state.limiter.allows(requester.prefix, &queue, now);
        if !admitted || owner.is_none() {
            return ReserveOutcome::Denied;
        }
        let Some(nonce) = self
            .challenges
            .issue_intro_ticket(&queue, &requester.asker())
        else {
            return ReserveOutcome::Denied;
        };
        state.limiter.charge(requester.prefix, &queue, now);
        ReserveOutcome::Ticket(IntroTicket::new(*nonce.as_bytes()))
    }
}
