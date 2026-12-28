// SPDX-License-Identifier: AGPL-3.0-only
//! The streams of the block protocol that a swarm loop hands over (ADR 0009 section 2.9). Each
//! is answered in a task of its own, for the peer and the source of its connection.

use std::collections::HashMap;

use libp2p::{PeerId, core::ConnectedPoint, swarm::ConnectionId};
use pigeon_net::{blocks::serve, bulk::BulkStream, forwarding::InnerStream};

use super::{budget::Requester, serve::ObjectServer};
use crate::{
    connection_gate::{PrefixLengths, SourceKeys},
    forwarding::ServesPaths,
    node_proof::ConnectionClass,
};

/// What one instance serves of its objects, with the source of each open connection.
pub(crate) struct ObjectStreams {
    server: Option<ObjectServer>,
    prefixes: PrefixLengths,
    /// Where the other end of each connection is. A connection that this node dialed counts too:
    /// the peer there asks for objects like any other.
    sources: HashMap<ConnectionId, SourceKeys>,
}

impl ObjectStreams {
    /// An instance that serves nothing.
    pub(crate) fn none(prefixes: PrefixLengths) -> Self {
        Self {
            server: None,
            prefixes,
            sources: HashMap::new(),
        }
    }

    /// Serves from `server` from now on.
    pub(crate) fn serve_from(&mut self, server: ObjectServer) {
        self.server = Some(server);
    }

    /// A connection was made.
    pub(crate) fn connected(&mut self, connection: ConnectionId, endpoint: &ConnectedPoint) {
        let source = self
            .prefixes
            .keys_of_multiaddr(endpoint.get_remote_address());
        self.sources
            .extend(source.map(|source| (connection, source)));
    }

    /// A connection ended.
    pub(crate) fn closed(&mut self, connection: ConnectionId) {
        self.sources.remove(&connection);
    }

    /// Answers the requests of `stream`, which came on a connection of `class`. A stream whose
    /// source is not known is dropped: nobody would pay for it.
    pub(crate) fn serve(&self, stream: BulkStream, class: Option<ConnectionClass>) {
        let source = self.sources.get(&stream.connection_id());
        let (Some(server), Some(source)) = (&self.server, source) else {
            return;
        };
        let requester = Requester::Direct {
            peer: stream.peer(),
            source: *source,
        };
        let provider = server.provider(requester, class);
        // The stream is dropped at its end and at its first error.
        tokio::spawn(async move { serve(stream, &provider).await });
    }

    /// What answers a peer at the far end of a path; `None` on an instance that serves nothing.
    pub(crate) fn of_a_path(&self) -> Option<impl ServesPaths + use<>> {
        self.server.clone()
    }

    /// Writes the summary line of the last interval ([`ObjectServer::flush_summary`]).
    pub(crate) fn flush_summary(&self) {
        if let Some(server) = &self.server {
            server.flush_summary();
        }
    }
}

impl ServesPaths for ObjectServer {
    /// Whoever the owner lists, a peer on a path pays like any other: it has no connection here.
    async fn serve(self, requester: PeerId, channel: InnerStream<BulkStream>) {
        let requester = Requester::Forwarded { peer: requester };
        let provider = self.provider(requester, None);
        // The path is over at its end and at its first error.
        let _ = serve(channel, &provider).await;
    }
}

#[cfg(test)]
mod tests;
