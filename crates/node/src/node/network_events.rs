// SPDX-License-Identifier: AGPL-3.0-only
//! The request that names the network of its connection (ADR 0038 section 2.1).
//! It starts no job and reads no store: the answer is the same for every network.

use libp2p::{request_response::ResponseChannel, swarm::ConnectionId};
use pigeon_net::directory::codec::DirectoryAnswer;
use pigeon_proto::directory::{DirectoryResponse, ErrorCode};

use super::{Node, drop_summary::Protocol};
use crate::networks::Scope;

impl Node {
    /// Puts `connection` in `scope`, the one its `OpenNetwork` asks for, and
    /// answers. After anything else on the connection, a second `OpenNetwork`
    /// included, the connection is closed with no answer.
    pub(super) fn open_network(
        &mut self,
        connection: ConnectionId,
        scope: Scope,
        channel: ResponseChannel<DirectoryAnswer>,
    ) {
        let response = match scope {
            Scope::Closing => DirectoryResponse::error(ErrorCode::Invalid),
            Scope::Public | Scope::Named(_) => DirectoryResponse::OpenNetwork,
        };
        if !self.scopes.begin(connection, scope) {
            self.swarm.close_connection(connection);
            return;
        }
        if self.directory.serves() {
            self.request_policy.send_answer(
                Protocol::Directory,
                &mut self.swarm.behaviour_mut().inner_mut().directory,
                channel,
                // At most a few bytes: they take no part of the response budget.
                DirectoryAnswer::held(response, ()),
            );
        }
    }

    /// Closes `connection` when its refused `OpenNetwork` was answered: the refusal
    /// has left, or it never will.
    pub(super) fn close_when_refused(&mut self, connection: ConnectionId) {
        if self.scopes.is_closing(connection) {
            self.swarm.close_connection(connection);
        }
    }
}
