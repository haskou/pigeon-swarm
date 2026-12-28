// SPDX-License-Identifier: AGPL-3.0-only
//! The two requests about the connection itself. `OpenNetwork` names its network (ADR
//! 0038 section 2.1): it starts no job and reads no store, and the answer is the same
//! for every network. `ProveAccess` proves the account of the client (ADR 0039 section
//! 2.1).

use std::time::Instant;

use libp2p::{PeerId, request_response::ResponseChannel, swarm::ConnectionId};
use pigeon_net::{budget::Reserve, directory::codec::DirectoryAnswer};
use pigeon_proto::{
    directory::{DirectoryResponse, ErrorCode, ProveAccess},
    identity_records::NetworkId,
};

use super::{Node, drop_summary::Protocol};
use crate::{directory::Requester, networks::Scope};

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

    /// Checks the account proof of a connection in `scope` and answers with the networks
    /// it opens. A connection sends one proof, right or wrong: at a second one it is
    /// closed with no answer.
    pub(super) fn prove_access(
        &mut self,
        (client, connection): (PeerId, ConnectionId),
        scope: Scope,
        proof: Box<ProveAccess>,
        reserve: Option<Reserve>,
        channel: ResponseChannel<DirectoryAnswer>,
    ) {
        let opened = match scope {
            Scope::Public => None,
            Scope::Named(network) => Some(network),
            Scope::Closing => return,
        };
        let Some(networks) = self.networks.clone() else {
            return;
        };
        if !self.proofs.begin(connection) {
            self.swarm.close_connection(connection);
            return;
        }
        let requester = Requester {
            source: self.request_policy.source_of(connection),
            at: Instant::now(),
        };
        let checking = self.account_proofs.clone();
        self.directory
            .start_proof(connection, requester, reserve, channel, move || {
                let public = NetworkId::public();
                let network = opened.as_ref().unwrap_or(&public);
                let device = checking.and_then(|proofs| proofs.check(network, &client, &proof));
                let answer = networks.proof_answer(opened.as_ref(), &proof, device.as_ref());
                (answer, device)
            });
    }

    /// Closes `connection` when its refused `OpenNetwork` was answered: the refusal
    /// has left, or it never will.
    pub(super) fn close_when_refused(&mut self, connection: ConnectionId) {
        if self.scopes.is_closing(connection) {
            self.swarm.close_connection(connection);
        }
    }
}
