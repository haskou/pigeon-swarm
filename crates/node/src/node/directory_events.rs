// SPDX-License-Identifier: AGPL-3.0-only
//! The requests of `/pigeon/directory/0` as the node receives them (ADR 0014 section
//! 2.1). The rules are [`DirectoryService`](crate::directory); this module only admits
//! the request, hands it to the set of the network of its connection and sends the
//! answer.

use std::time::Instant;

use libp2p::{
    PeerId,
    request_response::{self, Event, Message, ResponseChannel},
    swarm::ConnectionId,
};
use pigeon_net::{
    budget::Reserve,
    directory::codec::{DirectoryAnswer, DirectoryNodeRequest},
};
use pigeon_proto::directory::DirectoryRequest;

use super::{Node, directory_jobs::Finished, drop_summary::Protocol};
use crate::{directory::Requester, networks::Scope, notify::RequestClass};

impl Node {
    /// A request of `/pigeon/directory/0`. It spends one token of its
    /// connection like a mailbox request (ADR 0014 section 2.1); over the rate
    /// or the read budget it is dropped unanswered, before any store access or
    /// signature check.
    pub(super) fn on_directory_event(
        &mut self,
        event: request_response::Event<DirectoryNodeRequest, DirectoryAnswer>,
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
                    .admits(&peer, connection_id, Protocol::Directory, class)
                {
                    return;
                }
                match request {
                    DirectoryNodeRequest::Wire { request, reserve } => {
                        let client = (peer, connection_id);
                        self.on_directory_request(client, request, reserve, channel);
                    }
                    DirectoryNodeRequest::OverBudget => {
                        // Dropped with the channel, no bytes; counted, never logged.
                        if self.directory.serves() {
                            self.directory.read_over_budget();
                        }
                    }
                }
            }
            Event::InboundFailure {
                peer,
                connection_id,
                error,
                ..
            } => {
                // Includes requests rejected by the size limits of the codec.
                tracing::debug!(%peer, %error, "inbound directory request failed");
                self.close_when_refused(connection_id);
            }
            Event::ResponseSent { connection_id, .. } => self.close_when_refused(connection_id),
            Event::Message { .. } | Event::OutboundFailure { .. } => {}
        }
    }

    /// Starts the answer to a request of the directory protocol, in the network of
    /// its connection. `OpenNetwork` decides that network and starts no job; an account
    /// proof decides who asks from then on.
    fn on_directory_request(
        &mut self,
        (client, connection): (PeerId, ConnectionId),
        request: DirectoryRequest,
        reserve: Option<Reserve>,
        channel: ResponseChannel<DirectoryAnswer>,
    ) {
        let request = match request {
            DirectoryRequest::OpenNetwork { network_id } => {
                return self.open_network(connection, Scope::Named(network_id), channel);
            }
            DirectoryRequest::UnreadableOpenNetwork(_) => {
                return self.open_network(connection, Scope::Closing, channel);
            }
            request => request,
        };
        let requester = Requester {
            source: self.request_policy.source_of(connection),
            at: Instant::now(),
        };
        let scope = self.scopes.of(connection);
        if scope != Scope::Closing {
            self.classes.note(connection, RequestClass::Named);
        }
        let request = match request {
            DirectoryRequest::ProveAccess(proof) => {
                return self.prove_access((client, connection), scope, proof, reserve, channel);
            }
            request => request,
        };
        match (scope, &self.networks) {
            (Scope::Public, _) => self.directory.start(requester, request, reserve, channel),
            (Scope::Named(network), Some(networks)) if self.directory.serves() => {
                let device = self.proofs.device(connection);
                let route = networks.directory(&network, device, &request);
                self.directory
                    .start_routed(route, requester, request, reserve, channel);
            }
            (Scope::Named(_) | Scope::Closing, _) => {}
        }
    }

    /// Hands an answer of the directory jobs to the swarm.
    pub(super) fn send_directory_answer(&mut self, finished: Finished) {
        if let Some((connection, device)) = finished.proved {
            self.proofs.proved(connection, device);
        }
        // As for the mailbox: the reserve goes into the codec with the answer.
        let (channel, answer, slot) = finished.into_answer();
        // A request dropped by a full verification gate has no answer: the
        // channel is dropped, which ends the stream with no bytes (spec 4.5). No
        // log line: a flood must not also flood the log.
        if let Some(answer) = answer {
            // Counted, not logged: a peer can make this happen with every
            // request it sends.
            self.request_policy.send_answer(
                Protocol::Directory,
                &mut self.swarm.behaviour_mut().inner_mut().directory,
                channel,
                answer,
            );
        }
        // The job slot returns only now, with the answer taken by the swarm.
        drop(slot);
    }
}
