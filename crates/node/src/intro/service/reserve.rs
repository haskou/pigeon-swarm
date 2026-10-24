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
        // Cheapest refusal first: the in-memory limiter before the custodian
        // lookup (a store read). ADR 0021 2.14 prices both refusals the same
        // (t_dec + t_rl), so this changes only which refusal is cheaper to
        // reach, not what either refusal costs (security-lead review, finding 3).
        if !state.limiter.allows(requester.prefix, &queue, now) {
            return ReserveOutcome::Denied;
        }
        if self
            .queue_owner(&state, &queue, &request.account_id, request.device_id)
            .is_none()
        {
            return ReserveOutcome::Denied;
        }
        let Some(nonce) = self.challenges.issue_intro_ticket(&queue, &requester.peer) else {
            return ReserveOutcome::Denied;
        };
        state.limiter.charge(requester.prefix, &queue, now);
        ReserveOutcome::Ticket(IntroTicket::new(*nonce.as_bytes()))
    }
}
