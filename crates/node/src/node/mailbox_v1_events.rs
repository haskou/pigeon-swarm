// SPDX-License-Identifier: AGPL-3.0-only
//! The requests of `/pigeon/mailbox/1` as the node receives them (ADR 0021
//! section 2.12). The rules are [`MailboxV1Service`](crate::mailbox_v1); this
//! module only admits the request, hands it over and sends the answer. A
//! request the codec refused (too large, malformed, not canonical, a challenge
//! for the intro ticket purpose) is answered `INVALID` here, whatever the
//! reason, and never reaches the service.

use libp2p::request_response::{self, Event, Message};
use pigeon_net::mailbox_v1::WireRequest;
use pigeon_proto::mailbox_v1::{ErrorCode, Response};

use super::{Node, drop_summary::Protocol};
use crate::mailbox_v1::Peers;

impl Node {
    /// A request of `/pigeon/mailbox/1`. It spends one token of its connection
    /// like every other request (PS-128); over the rate it is dropped
    /// unanswered, before any store access, challenge or signature check.
    pub(super) fn on_mailbox_v1_event(
        &mut self,
        event: request_response::Event<WireRequest, Response>,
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
                if !self
                    .request_policy
                    .admits(&peer, connection_id, Protocol::MailboxV1)
                {
                    return;
                }
                let Some(service) = &self.mailbox_v1 else {
                    // Not served: the channel is dropped, the stream ends.
                    return;
                };
                let response = match request {
                    WireRequest::Request(request) => {
                        let local = *self.swarm.local_peer_id();
                        service.handle(
                            Peers {
                                local: &local,
                                remote: &peer,
                                source: self.request_policy.source_of(connection_id),
                                replica_treatment: self.replica_peers.grants(&peer),
                            },
                            &request,
                        )
                    }
                    WireRequest::Refused(reason) => {
                        // The reason names a limit or a rule, never content.
                        tracing::debug!(%peer, %reason, "mailbox/1 request refused");
                        Response::Error(ErrorCode::Invalid)
                    }
                };
                // A requester that closed its stream is counted, not logged: a
                // peer can make this happen with every request it sends.
                self.request_policy.send_answer(
                    Protocol::MailboxV1,
                    &mut self.swarm.behaviour_mut().mailbox_v1,
                    channel,
                    response,
                );
            }
            Event::InboundFailure { peer, error, .. } => {
                // Includes requests rejected by the size limits of the codec.
                tracing::debug!(%peer, %error, "inbound mailbox/1 request failed");
            }
            Event::Message { .. } | Event::OutboundFailure { .. } | Event::ResponseSent { .. } => {}
        }
    }
}
