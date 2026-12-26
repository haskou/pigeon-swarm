// SPDX-License-Identifier: AGPL-3.0-only
//! The requests of `/pigeon/mailbox/1` as the node receives them (ADR 0021
//! section 2.12). The rules are [`MailboxV1Service`](crate::mailbox_v1); this
//! module only admits the request, hands it over and sends the answer. A
//! request the codec refused (too large, malformed, not canonical, a challenge
//! for the intro ticket purpose) is answered `INVALID` here, whatever the
//! reason, and never reaches the service.

use std::time::Instant;

use libp2p::request_response::{self, Event, Message, ResponseChannel};
use pigeon_net::mailbox_v1::{Answer, NodeRequest, WireRequest};
use pigeon_proto::mailbox_v1::{ChallengeRequest, ErrorCode, Request};

use super::{Node, drop_summary::Protocol, mailbox_jobs::Caller};
use crate::{networks::Scope, notify::RequestClass};

/// Whether `request` asks for the challenge of an account proof, which may come before
/// the request that names the network of the connection (ADR 0039 section 2.1).
const fn is_access_challenge(request: &NodeRequest) -> bool {
    matches!(
        request,
        NodeRequest::Wire {
            wire: WireRequest::Request(Request::Challenge(ChallengeRequest::NetworkAccess(_))),
            ..
        }
    )
}

impl Node {
    /// A request of `/pigeon/mailbox/1`. It spends one token of its connection
    /// like every other request; over the rate it is dropped
    /// unanswered, before any store access, challenge or signature check. A
    /// request that passes goes to the mailbox jobs, which run it off the swarm
    /// loop (`mailbox_jobs`); the answer comes back through
    /// [`Node::send_mailbox_answer`].
    pub(super) fn on_mailbox_v1_event(
        &mut self,
        event: request_response::Event<NodeRequest, Answer>,
    ) {
        match event {
            Event::Message {
                peer,
                connection_id,
                message:
                    Message::Request {
                        request, channel, ..
                    },
            } => {
                let class = self.class_of(connection_id);
                if !self
                    .request_policy
                    .admits(&peer, connection_id, Protocol::MailboxV1, class)
                {
                    return;
                }
                let now = Instant::now();
                let scope = if is_access_challenge(&request) {
                    self.scopes.seen(connection_id)
                } else {
                    self.scopes.of(connection_id)
                };
                let named = match scope {
                    Scope::Public => None,
                    Scope::Named(network) => Some(network),
                    Scope::Closing => return,
                };
                match request {
                    NodeRequest::Wire {
                        wire: WireRequest::Request(request),
                        reserve,
                    } => {
                        self.classes.note(connection_id, RequestClass::of(&request));
                        let caller = Caller {
                            local: *self.swarm.local_peer_id(),
                            remote: peer,
                            source: self.request_policy.source_of(connection_id),
                            // A `--peer` is a peer of the public network.
                            replica_treatment: named.is_none()
                                && self.replica_peers.grants(&peer, class),
                        };
                        // Not served, over the `Register` rate, class full or
                        // over the response budget: see `MailboxJobs::start`. The
                        // read reserve goes with the request.
                        match (&named, &self.networks) {
                            (None, _) => {
                                self.mailbox_jobs
                                    .start(&caller, request, reserve, channel, now);
                            }
                            (Some(network), Some(networks)) => {
                                let device = self.proofs.device(connection_id);
                                let route = networks.mailbox(network, device, &request);
                                self.mailbox_jobs
                                    .start_routed(route, &caller, request, reserve, channel, now);
                            }
                            (Some(_), None) => {}
                        }
                    }
                    NodeRequest::Wire {
                        wire: WireRequest::Refused(reason),
                        ..
                    } => {
                        if !self.mailbox_jobs.serves() {
                            return;
                        }
                        // The reason names a limit or a rule, never content.
                        tracing::debug!(%peer, %reason, "mailbox/1 request refused");
                        // A requester that closed its stream is counted, not
                        // logged: a peer can make this happen with every request.
                        self.refuse(named.is_some(), channel, ErrorCode::Invalid, now);
                    }
                    NodeRequest::OverBudget => {
                        if !self.mailbox_jobs.serves() {
                            return;
                        }
                        // The codec read the first byte and no other: the
                        // request did not fit the read budget. `INTERNAL`, not
                        // `INVALID`: the SDK returns the first as a transport
                        // error that its caller may retry, the second as a
                        // permanent refusal, and a peer that only fills the budget
                        // must not be able to make honest writes fail for good. Counted,
                        // not logged: a peer can do this with every stream.
                        self.mailbox_jobs.read_over_budget();
                        self.refuse(named.is_some(), channel, ErrorCode::Internal, now);
                    }
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                // Includes requests rejected by the size limits of the codec.
                tracing::debug!(%peer, %error, "inbound mailbox/1 request failed");
            }
            Event::Message { .. } | Event::OutboundFailure { .. } | Event::ResponseSent { .. } => {}
        }
    }

    /// Refuses a request that starts no job: at once, or at the floor of the
    /// refusals when its connection `named` a network.
    fn refuse(
        &mut self,
        named: bool,
        channel: ResponseChannel<Answer>,
        code: ErrorCode,
        now: Instant,
    ) {
        if named {
            self.mailbox_jobs.refuse_later(channel, code, now);
        } else {
            self.request_policy.send_answer(
                Protocol::MailboxV1,
                &mut self.swarm.behaviour_mut().inner_mut().mailbox_v1,
                channel,
                Answer::inline(code),
            );
        }
    }
}
