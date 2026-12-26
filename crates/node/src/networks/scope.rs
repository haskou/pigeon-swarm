// SPDX-License-Identifier: AGPL-3.0-only
//! Which network each connection is in (ADR 0038 section 2.1): the public one,
//! unless the first request of the connection names another. It never changes.

use std::collections::HashMap;

use libp2p::swarm::ConnectionId;
use pigeon_proto::identity_records::NetworkId;

/// The network of a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// The public network: the first request named no network.
    Public,
    /// The network that the first request named, served or not.
    Named(NetworkId),
    /// The first request named no valid network: the connection closes when the
    /// refusal has left, and nothing else on it is served.
    Closing,
}

/// The network of every connection that sent a request.
#[derive(Debug, Default)]
pub(crate) struct ConnectionScopes(HashMap<ConnectionId, Scope>);

impl ConnectionScopes {
    /// Gives `connection` its scope, when nothing came on it before. `false`
    /// leaves the scope as it is: the caller closes the connection.
    #[must_use]
    pub(crate) fn begin(&mut self, connection: ConnectionId, scope: Scope) -> bool {
        let first = !self.0.contains_key(&connection);
        if first {
            self.0.insert(connection, scope);
        }
        first
    }

    /// The scope of `connection` for a request that names no network: the public
    /// one from now on, when this is its first.
    pub(crate) fn of(&mut self, connection: ConnectionId) -> Scope {
        self.0.entry(connection).or_insert(Scope::Public).clone()
    }

    /// The scope of `connection` for the challenge of an account proof, which may come
    /// before the request that names the network: it decides nothing.
    pub(crate) fn seen(&self, connection: ConnectionId) -> Scope {
        self.0.get(&connection).cloned().unwrap_or(Scope::Public)
    }

    /// Whether `connection` waits only for its refusal to leave.
    pub(crate) fn is_closing(&self, connection: ConnectionId) -> bool {
        self.0.get(&connection) == Some(&Scope::Closing)
    }

    /// Forgets a connection that closed.
    pub(crate) fn forget(&mut self, connection: ConnectionId) {
        self.0.remove(&connection);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(id: &[u8]) -> Scope {
        Scope::Named(NetworkId::new(id.to_vec()).unwrap())
    }

    #[test]
    fn the_first_request_decides_and_nothing_changes_it() {
        let mut scopes = ConnectionScopes::default();
        let (public, private, refused) = (
            ConnectionId::new_unchecked(1),
            ConnectionId::new_unchecked(2),
            ConnectionId::new_unchecked(3),
        );

        assert_eq!(scopes.of(public), Scope::Public);
        assert!(!scopes.begin(public, named(b"one")), "after a request");
        assert_eq!(scopes.of(public), Scope::Public);

        assert_eq!(scopes.seen(private), Scope::Public);
        assert!(scopes.begin(private, named(b"one")), "only seen before");
        assert_eq!(scopes.seen(private), named(b"one"));
        assert_eq!(scopes.of(private), named(b"one"));
        assert!(!scopes.begin(private, named(b"one")), "a second time");
        assert!(!scopes.begin(private, named(b"two")), "another network");
        assert_eq!(scopes.of(private), named(b"one"));

        assert!(scopes.begin(refused, Scope::Closing));
        assert_eq!(scopes.of(refused), Scope::Closing);
        assert!(scopes.is_closing(refused));
        assert!(!scopes.is_closing(private));
        assert!(!scopes.is_closing(ConnectionId::new_unchecked(4)));
    }

    #[test]
    fn a_connection_that_closed_is_forgotten() {
        let mut scopes = ConnectionScopes::default();
        let connection = ConnectionId::new_unchecked(1);
        assert!(scopes.begin(connection, named(b"one")));

        scopes.forget(connection);

        assert!(scopes.0.is_empty());
    }
}
