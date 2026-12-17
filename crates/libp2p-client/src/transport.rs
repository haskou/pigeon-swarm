// SPDX-License-Identifier: AGPL-3.0-only
//! One authenticated `libp2p` connection to one node, for any request-response
//! protocol of the node: the mailbox protocol ([`crate::libp2p_node`]) and the
//! directory protocol ([`crate::directory_node`]) share it. The versions it
//! proposes, and the floor under which it proposes none, are those of a
//! [`ProtocolOffer`].
//!
//! Each [`Connection`] owns one swarm with a fresh in-memory identity and one
//! connection to one node. The node peer id that goes into a signed proof is
//! the one the handshake authenticated: the address must end in
//! `/p2p/<peer-id>`, libp2p refuses a node that proves another id, and no peer
//! id is ever taken from a message.

use std::time::Duration;

use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    futures::StreamExt as _,
    multiaddr::Protocol,
    noise,
    request_response::{self, OutboundRequestId, ProtocolSupport},
    swarm::SwarmEvent,
    tcp,
};

use pigeon_crypto::clock::timeout;
use pigeon_net::transport::TransportWindows;
use pigeon_platform::timer::TokioTimer;

use pigeon_sdk::error::TransportError;

use crate::offer::ProtocolOffer;

/// How long one connection attempt or one request may take. A mailbox request
/// can carry a 256 KiB blob.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an idle connection is kept; a receiver polls well inside this.
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// A request-response codec this connection can carry.
pub trait ClientCodec:
    request_response::Codec<Protocol = StreamProtocol> + Default + Clone + Send + 'static
where
    <Self as request_response::Codec>::Request: Send,
    <Self as request_response::Codec>::Response: Send,
{
}

impl<T> ClientCodec for T
where
    T: request_response::Codec<Protocol = StreamProtocol> + Default + Clone + Send + 'static,
    T::Request: Send,
    T::Response: Send,
{
}

/// The peer id at the end of `/p2p/<peer-id>`.
fn peer_of(address: &Multiaddr) -> Option<PeerId> {
    match address.iter().last() {
        Some(Protocol::P2p(peer)) => Some(peer),
        _ => None,
    }
}

/// An authenticated connection to one node that speaks the protocol of `C`.
pub struct Connection<C: ClientCodec> {
    /// Boxed so that the futures of the callers, which hold several connections across awaits,
    /// stay under the large-future bound of clippy.
    swarm: Box<Swarm<request_response::Behaviour<C>>>,
    /// The node's peer id, proven by the handshake of this connection.
    peer: PeerId,
    /// The ids this connection proposes and the floor under them.
    offer: ProtocolOffer,
}

impl<C: ClientCodec> Connection<C> {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for
    /// the handshake. `offer` holds the ids this connection proposes, newest
    /// first. The dial and every request are bounded on the tokio timer, which
    /// holds no state, so the connection grows by nothing.
    ///
    /// # Errors
    /// [`TransportError`] for a malformed address, a failed or timed-out dial.
    pub async fn open(address: &str, offer: ProtocolOffer) -> Result<Self, TransportError> {
        let address: Multiaddr = address
            .parse()
            .map_err(|_| TransportError::InvalidAddress)?;
        let peer = peer_of(&address).ok_or(TransportError::InvalidAddress)?;
        let mut swarm = Box::new(build_swarm::<C>(&offer)?);
        swarm.dial(address).map_err(TransportError::connect)?;
        timeout(&TokioTimer, OPERATION_TIMEOUT, async {
            loop {
                if let Some(outcome) = dialled(swarm.select_next_some().await, &peer) {
                    return outcome;
                }
            }
        })
        .await
        .map_err(|_| TransportError::TimedOut)??;
        Ok(Self { swarm, peer, offer })
    }

    /// The node's peer id, as the handshake of this connection proved it.
    #[must_use]
    pub const fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// The peer id this client presents on this connection. It is made fresh
    /// for the connection and shared with no other (ADR 0018 option A, ADR 0021
    /// section 2.13), so the node cannot link two connections by it.
    #[must_use]
    pub fn local_peer(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Sends one request and waits for its response.
    ///
    /// # Errors
    /// [`TransportError::Request`] when the stream fails, or when the node serves none of the ids
    /// of the offer (its cause is then a [`crate::offer::FloorRefusal`] that names the protocol
    /// and the floor); [`TransportError::TimedOut`] when the node does not answer in time.
    pub async fn request(&mut self, request: C::Request) -> Result<C::Response, TransportError> {
        let id = self.swarm.behaviour_mut().send_request(&self.peer, request);
        timeout(&TokioTimer, OPERATION_TIMEOUT, async {
            loop {
                if let SwarmEvent::Behaviour(event) = self.swarm.select_next_some().await
                    && let Some(outcome) = settled_by::<C>(event, id, &self.offer)
                {
                    return outcome;
                }
            }
        })
        .await
        .map_err(|_| TransportError::TimedOut)?
    }
}

/// The outcome of the dial of `peer` when `event` settles it, `None` for every other event: a
/// connection to another peer must not end this dial.
fn dialled<E>(event: SwarmEvent<E>, peer: &PeerId) -> Option<Result<(), TransportError>> {
    match event {
        SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == *peer => Some(Ok(())),
        SwarmEvent::OutgoingConnectionError { error, .. } => {
            Some(Err(TransportError::connect(error)))
        }
        _ => None,
    }
}

/// The outcome of request `id` when `event` settles it, `None` when the event
/// belongs to another request or is no answer at all: a response or a failure
/// of a different request must not end this one.
fn settled_by<C: ClientCodec>(
    event: request_response::Event<C::Request, C::Response>,
    id: OutboundRequestId,
    offer: &ProtocolOffer,
) -> Option<Result<C::Response, TransportError>> {
    match event {
        request_response::Event::Message {
            message:
                request_response::Message::Response {
                    request_id,
                    response,
                },
            ..
        } if request_id == id => Some(Ok(response)),
        request_response::Event::OutboundFailure {
            request_id,
            error: request_response::OutboundFailure::UnsupportedProtocols,
            ..
        } if request_id == id => Some(Err(TransportError::request(offer.node_below_floor()))),
        request_response::Event::OutboundFailure {
            request_id, error, ..
        } if request_id == id => Some(Err(TransportError::request(error))),
        _ => None,
    }
}

/// Builds a swarm with a fresh identity that speaks the ids of `offer` of one
/// request-response protocol over TCP or QUIC. Both transports take the windows of a client
/// connection from `pigeon_net::transport` (ADR 0021 section 2.14, "The client
/// connection"), so that a node cannot make the client hold more than four
/// streams of 256 KiB, whichever transport it dials.
fn build_swarm<C: ClientCodec>(
    offer: &ProtocolOffer,
) -> Result<Swarm<request_response::Behaviour<C>>, TransportError> {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise::Config::new, || {
            TransportWindows::CLIENT.yamux()
        })
        .map_err(TransportError::build)?
        .with_quic_config(|config| TransportWindows::CLIENT.quic(config))
        .with_behaviour(|_| {
            request_response::Behaviour::new(
                offer
                    .ids()
                    .iter()
                    .map(|id| (id.clone(), ProtocolSupport::Outbound)),
                request_response::Config::default().with_request_timeout(OPERATION_TIMEOUT),
            )
        })
        .map_err(TransportError::build)?
        .with_swarm_config(|config| config.with_idle_connection_timeout(IDLE_CONNECTION_TIMEOUT))
        .build();
    Ok(swarm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offer::mailbox_offer;
    use libp2p::{
        core::{ConnectedPoint, Endpoint, transport::PortUse},
        swarm::ConnectionId,
    };
    use pigeon_net::mailbox_v1::{MailboxV1ClientCodec, WireRequest, protocol};
    use pigeon_proto::mailbox_v1::{MailboxV1Error, Response};

    fn offer() -> ProtocolOffer {
        mailbox_offer(1).unwrap()
    }

    type MailboxEvent = request_response::Event<WireRequest, Response>;

    /// Two distinct outbound request ids, as a behaviour hands them out.
    fn two_request_ids() -> (OutboundRequestId, OutboundRequestId) {
        let mut behaviour = request_response::Behaviour::<MailboxV1ClientCodec>::new(
            [(protocol(), ProtocolSupport::Outbound)],
            request_response::Config::default(),
        );
        let peer = PeerId::random();
        let first = behaviour.send_request(&peer, WireRequest::Refused(MailboxV1Error::Malformed));
        let second = behaviour.send_request(&peer, WireRequest::Refused(MailboxV1Error::Malformed));
        (first, second)
    }

    fn response_event(request_id: OutboundRequestId) -> MailboxEvent {
        request_response::Event::Message {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            message: request_response::Message::Response {
                request_id,
                response: Response::Put,
            },
        }
    }

    fn failure_event(request_id: OutboundRequestId) -> MailboxEvent {
        request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id,
            error: request_response::OutboundFailure::ConnectionClosed,
        }
    }

    /// The event of an outbound connection whose handshake proved `peer_id`.
    fn established_event(peer_id: PeerId) -> SwarmEvent<()> {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id: ConnectionId::new_unchecked(0),
            endpoint: ConnectedPoint::Dialer {
                address: Multiaddr::empty(),
                role_override: Endpoint::Dialer,
                port_use: PortUse::Reuse,
            },
            num_established: std::num::NonZeroU32::MIN,
            concurrent_dial_errors: None,
            established_in: Duration::ZERO,
        }
    }

    #[test]
    fn a_connection_to_the_dialled_peer_settles_the_dial() {
        let peer = PeerId::random();
        assert_eq!(dialled(established_event(peer), &peer), Some(Ok(())));
    }

    #[test]
    fn a_connection_to_another_peer_does_not_settle_the_dial() {
        let (peer, other) = (PeerId::random(), PeerId::random());
        assert_eq!(dialled(established_event(other), &peer), None);
    }

    #[test]
    fn the_response_of_the_request_settles_it() {
        let (id, _) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(response_event(id), id, &offer());
        assert!(matches!(outcome, Some(Ok(Response::Put))));
    }

    #[test]
    fn the_response_of_another_request_does_not_settle_it() {
        let (id, other) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(response_event(other), id, &offer());
        assert!(outcome.is_none());
    }

    #[test]
    fn the_failure_of_the_request_settles_it_with_the_typed_cause() {
        use std::error::Error as _;

        let (id, _) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(failure_event(id), id, &offer());
        let Some(Err(error)) = outcome else {
            panic!("the failure of the request settles it");
        };
        assert!(matches!(error, TransportError::Request(_)), "{error:?}");
        assert!(error.source().is_some());
    }

    #[test]
    fn a_node_that_serves_no_offered_id_is_refused_with_the_protocol_and_the_floor() {
        use crate::offer::FloorRefusal;

        let (id, _) = two_request_ids();
        let event = request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id: id,
            error: request_response::OutboundFailure::UnsupportedProtocols,
        };

        let outcome = settled_by::<MailboxV1ClientCodec>(event, id, &offer());

        let Some(Err(TransportError::Request(cause))) = outcome else {
            panic!("an unsupported protocol settles the request as a failed request");
        };
        assert_eq!(
            cause.inner().downcast_ref::<FloorRefusal>(),
            Some(&FloorRefusal::NodeBelowFloor {
                protocol: "mailbox",
                floor: 1
            })
        );
    }

    #[test]
    fn an_unsupported_protocol_failure_of_another_request_does_not_settle_it() {
        let (id, other) = two_request_ids();
        let event = request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(0),
            request_id: other,
            error: request_response::OutboundFailure::UnsupportedProtocols,
        };

        let outcome = settled_by::<MailboxV1ClientCodec>(event, id, &offer());

        assert!(outcome.is_none());
    }

    #[test]
    fn the_failure_of_another_request_does_not_settle_it() {
        let (id, other) = two_request_ids();
        let outcome = settled_by::<MailboxV1ClientCodec>(failure_event(other), id, &offer());
        assert!(outcome.is_none());
    }

    #[tokio::test]
    async fn an_address_without_a_peer_id_is_refused() {
        let result =
            Connection::<MailboxV1ClientCodec>::open("/ip4/127.0.0.1/tcp/4001", offer()).await;
        assert_eq!(result.err(), Some(TransportError::InvalidAddress));
    }

    #[tokio::test]
    async fn a_text_that_is_not_a_multiaddr_is_refused() {
        let result = Connection::<MailboxV1ClientCodec>::open("node1:4001", offer()).await;
        assert_eq!(result.err(), Some(TransportError::InvalidAddress));
    }

    #[tokio::test]
    async fn a_refused_connection_keeps_the_libp2p_dial_error_as_its_typed_source() {
        use std::error::Error as _;

        // Nothing listens on port 1 of the loopback: the dial is refused.
        let address = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", PeerId::random());

        let result = Connection::<MailboxV1ClientCodec>::open(&address, offer()).await;

        let error = result.err().expect("the dial of a closed port fails");
        let TransportError::Connect(cause) = &error else {
            panic!("the dial of a closed port is a connect failure: {error:?}");
        };
        assert_eq!(error.to_string(), "cannot connect to the node");
        assert!(
            cause
                .inner()
                .downcast_ref::<libp2p::swarm::DialError>()
                .is_some(),
            "{error:?}"
        );
        assert!(error.source().is_some());
    }

    #[test]
    fn the_peer_id_is_read_from_the_address_suffix() {
        let peer = PeerId::random();
        let address: Multiaddr = format!("/ip4/10.0.0.1/tcp/4001/p2p/{peer}")
            .parse()
            .unwrap();
        assert_eq!(peer_of(&address), Some(peer));
    }
}
