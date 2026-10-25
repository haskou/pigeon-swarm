// SPDX-License-Identifier: AGPL-3.0-only
//! The requests of `/pigeon/mailbox/1` as the node receives them (ADR 0021
//! section 2.12). The rules are [`MailboxV1Service`](crate::mailbox_v1); this
//! module only admits the request, hands it over and sends the answer.

use libp2p::request_response::{self, Event, Message};
use pigeon_proto::mailbox_v1::{Request, Response};

use super::Node;
use crate::mailbox_v1::Peers;

impl Node {
    /// A request of `/pigeon/mailbox/1`. It spends one token of its connection
    /// like every other request (PS-128); over the rate it is dropped
    /// unanswered, before any store access, challenge or signature check.
    pub(super) fn on_mailbox_v1_event(
        &mut self,
        event: request_response::Event<Request, Response>,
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
                if !self.request_policy.admits(&peer, connection_id) {
                    return;
                }
                let Some(service) = &self.mailbox_v1 else {
                    // Not served: the channel is dropped, the stream ends.
                    return;
                };
                let local = *self.swarm.local_peer_id();
                let response = service.handle(
                    Peers {
                        local: &local,
                        remote: &peer,
                        source: self.request_policy.source_of(connection_id),
                    },
                    &request,
                );
                if self
                    .swarm
                    .behaviour_mut()
                    .mailbox_v1
                    .send_response(channel, response)
                    .is_err()
                {
                    tracing::warn!(%peer, "response not sent: the requester went away");
                }
            }
            Event::InboundFailure { peer, error, .. } => {
                // Includes requests rejected by the size limits of the codec.
                tracing::debug!(%peer, %error, "inbound mailbox/1 request failed");
            }
            Event::Message { .. } | Event::OutboundFailure { .. } | Event::ResponseSent { .. } => {}
        }
    }
}
