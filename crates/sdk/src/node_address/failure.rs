// SPDX-License-Identifier: AGPL-3.0-only
//! Why a connection to a typed node failed, told apart where the failure arose. The adapter that
//! resolves and dials a name classifies each failure as it meets it and wraps the state in
//! [`TransportError::Connect`]; a caller reads the state back with [`ConnectFailure::of`] and
//! never parses the text of a foreign error. A state carries no address, no name and no text of
//! the node or of the resolver: the lookup answer and the dial error are network input, and the
//! person is shown only the endpoint that they typed.

use crate::error::TransportError;

/// The reason a connection to a node was not made. For a failed dial that none of these
/// names, the adapter gives [`TransportError::Connect`] a cause of its own that names the kind and
/// holds, as these states do, no address, no name and no text of a foreign error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectFailure {
    /// The name could not be looked up, or it resolved to no usable address. A lookup that did
    /// not answer in time is [`TransportError::TimedOut`], not this.
    #[error("the node name could not be looked up")]
    DnsLookupFailed,
    /// An address of the name is one that no node is dialled at: the destination rule, or the
    /// dial filter of an address that someone else wrote, refused it before any socket opened.
    #[error("the destination of the node is refused")]
    DestinationRefused,
    /// Every address that was dialled answered that nothing accepts the connection.
    #[error("the node refused the connection")]
    ConnectionRefused,
    /// The node that answered proved another id than the one that the address names.
    #[error("the node proved another id than the one expected")]
    NodeIdChanged,
}

impl ConnectFailure {
    /// The state that `error` carries, `None` for any other failure.
    #[must_use]
    pub fn of(error: &TransportError) -> Option<Self> {
        let TransportError::Connect(cause) = error else {
            return None;
        };
        cause.inner().downcast_ref::<Self>().copied()
    }
}

/// Checks that the node of a connection is the peer that its address names: the one rule, used
/// by every SDK call that dials an address with a `/p2p` id (the first publication and the
/// linking code). The adapter refuses a node that proves another id as well
/// ([`ConnectFailure::NodeIdChanged`] on its own side); this states the rule again on the proven
/// id, so an adapter that forgot it cannot pass.
///
/// # Errors
/// [`ConnectFailure::NodeIdChanged`] when `proven` is not `addressed`.
pub(crate) fn check_addressed_peer(proven: &[u8], addressed: &[u8]) -> Result<(), ConnectFailure> {
    if proven == addressed {
        Ok(())
    } else {
        Err(ConnectFailure::NodeIdChanged)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    const STATES: [ConnectFailure; 4] = [
        ConnectFailure::DnsLookupFailed,
        ConnectFailure::DestinationRefused,
        ConnectFailure::ConnectionRefused,
        ConnectFailure::NodeIdChanged,
    ];

    #[test]
    fn a_state_wrapped_as_a_connect_failure_is_read_back() {
        for state in STATES {
            assert_eq!(
                ConnectFailure::of(&TransportError::connect(state)),
                Some(state)
            );
        }
    }

    #[test]
    fn a_connect_failure_of_another_cause_is_no_state() {
        let error = TransportError::connect(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert_eq!(ConnectFailure::of(&error), None);
    }

    #[test]
    fn a_state_in_another_kind_of_failure_is_no_state() {
        assert_eq!(ConnectFailure::of(&TransportError::TimedOut), None);
        let request = TransportError::request(ConnectFailure::ConnectionRefused);
        assert_eq!(ConnectFailure::of(&request), None);
    }

    #[test]
    fn a_node_is_the_addressed_peer_only_when_the_ids_are_equal() {
        assert_eq!(check_addressed_peer(&[1, 2, 3], &[1, 2, 3]), Ok(()));
        for proven in [&[1, 2, 4][..], &[1, 2][..], &[1, 2, 3, 4][..], &[][..]] {
            assert_eq!(
                check_addressed_peer(proven, &[1, 2, 3]),
                Err(ConnectFailure::NodeIdChanged)
            );
        }
    }

    #[test]
    fn the_four_states_read_differently() {
        let texts: std::collections::BTreeSet<String> =
            STATES.iter().map(ToString::to_string).collect();
        assert_eq!(texts.len(), STATES.len());
    }
}
