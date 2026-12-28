// SPDX-License-Identifier: AGPL-3.0-only
//! A [`Punching`] with its handlers and no swarm: a test opens and ends connections, and
//! the rig carries every message between the two sides. It asks only what any behaviour of
//! `libp2p` answers, so it knows nothing of what stands behind [`Punching`].

use std::collections::HashMap;

use libp2p::{
    core::ConnectedPoint,
    futures::task::noop_waker_ref,
    swarm::{
        CloseConnection, ConnectionHandler as _, ConnectionHandlerEvent, NotifyHandler,
        behaviour::{ConnectionClosed, ConnectionEstablished},
    },
};

use super::*;
use crate::{
    connection_gate::ConnectionPath,
    peer_cache::test_builders::{dialer, listener, tcp_address},
};

/// More messages than any test exchanges: past it, two sides call each other for ever.
const MOST_STEPS: usize = 10_000;

/// A node whose operator named its address.
pub(super) fn named() -> PunchRules {
    PunchRules {
        policy: DialPolicy::Public,
        public_addresses: vec![tcp_address([203, 0, 114, 7])],
    }
}

/// How a connection came to be.
#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    /// Through a relay, dialed by the peer: this node was asked.
    Asked,
    /// Through a relay, dialed by this node: it asks.
    Asks,
    /// Direct, dialed by the peer.
    DirectIn,
    /// Direct, dialed by this node.
    DirectOut,
}

impl Kind {
    fn point(self, number: u8) -> ConnectedPoint {
        // Another relay and another source every time.
        let relay = tcp_address([198, 51, number, 1])
            .with(libp2p::multiaddr::Protocol::P2p(PeerId::random()))
            .with(libp2p::multiaddr::Protocol::P2pCircuit);
        match self {
            Self::Asked => ConnectedPoint::Listener {
                local_addr: relay.clone(),
                send_back_addr: relay,
            },
            Self::Asks => dialer(relay),
            Self::DirectIn => listener(tcp_address([8, 8, number, 1])),
            Self::DirectOut => dialer(tcp_address([9, 9, number, 1])),
        }
    }
}

/// One connection of a test and what became of it.
struct Connection {
    peer: PeerId,
    point: ConnectedPoint,
    /// `None` when it is gone.
    handler: Option<THandler<Punching>>,
    streams: usize,
    closed: bool,
}

pub(super) struct Rig {
    pub(super) punching: Punching,
    pub(super) start: Instant,
    connections: HashMap<ConnectionId, Connection>,
    ended: Vec<PunchEnded>,
    dials: usize,
}

impl Rig {
    pub(super) fn new(rules: PunchRules) -> Self {
        Self {
            punching: Punching::new(PeerId::random(), rules),
            start: Instant::now(),
            connections: HashMap::new(),
            ended: Vec::new(),
            dials: 0,
        }
    }

    /// A connection of `kind` with a new peer finished its handshake.
    pub(super) fn open(&mut self, kind: Kind) -> ConnectionId {
        self.open_with(PeerId::random(), kind)
    }

    pub(super) fn open_with(&mut self, peer: PeerId, kind: Kind) -> ConnectionId {
        let number = self.connections.len();
        let id = ConnectionId::new_unchecked(number);
        let point = kind.point(u8::try_from(number % 100).unwrap());
        let handler = match &point {
            ConnectedPoint::Listener {
                local_addr,
                send_back_addr,
            } => self.punching.handle_established_inbound_connection(
                id,
                peer,
                local_addr,
                send_back_addr,
            ),
            ConnectedPoint::Dialer {
                address,
                role_override,
                port_use,
            } => self.punching.handle_established_outbound_connection(
                id,
                peer,
                address,
                *role_override,
                *port_use,
            ),
        };
        self.punching
            .on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id: id,
                endpoint: &point,
                failed_addresses: &[],
                other_established: 0,
            }));
        let connection = Connection {
            peer,
            point,
            handler: Some(handler.unwrap()),
            streams: 0,
            closed: false,
        };
        self.connections.insert(id, connection);
        self.settle();
        id
    }

    /// The proof of the peer verified, with a place for one more connection of it.
    pub(super) fn prove(&mut self, id: ConnectionId) {
        self.prove_at(id, true, self.start);
    }

    pub(super) fn prove_at(&mut self, id: ConnectionId, has_room: bool, now: Instant) {
        self.punching.proven(id, has_room, now);
        self.settle();
    }

    /// The connection is gone, whoever ended it.
    pub(super) fn gone(&mut self, id: ConnectionId) {
        let connection = self.connections.get_mut(&id).unwrap();
        connection.handler = None;
        let (peer_id, point) = (connection.peer, connection.point.clone());
        self.punching
            .on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
                peer_id,
                connection_id: id,
                endpoint: &point,
                cause: None,
                remaining_established: 0,
            }));
        self.settle();
    }

    /// How many streams the handler asked for.
    pub(super) fn streams(&self, id: ConnectionId) -> usize {
        self.connections[&id].streams
    }

    /// Whether the behaviour asked for the end of the connection.
    pub(super) fn is_closed(&self, id: ConnectionId) -> bool {
        self.connections[&id].closed
    }

    pub(super) fn is_open(&self, id: ConnectionId) -> bool {
        self.connections[&id].handler.is_some()
    }

    /// The results told about the peer of the connection: whether each was direct.
    pub(super) fn ended(&self, id: ConnectionId) -> Vec<bool> {
        let peer = self.connections[&id].peer;
        self.ended
            .iter()
            .filter(|ended| ended.peer == peer)
            .map(|ended| ended.direct)
            .collect()
    }

    /// The relayed connection was closed with one result and without a stream or a dial.
    #[track_caller]
    pub(super) fn assert_ended_without_exchange(&self, id: ConnectionId, direct: bool) {
        let connection = &self.connections[&id];
        assert_eq!(
            ConnectionPath::at(&connection.point),
            ConnectionPath::Relayed
        );
        assert_eq!(connection.streams, 0, "an exchange started");
        assert!(connection.closed, "the relayed connection stays");
        assert_eq!(self.ended(id), [direct]);
        assert_eq!(self.dials, 0);
    }

    /// Carries messages between the behaviour and the handlers until both are silent.
    fn settle(&mut self) {
        let mut cx = Context::from_waker(noop_waker_ref());
        for _ in 0..MOST_STEPS {
            if !(self.poll_behaviour(&mut cx) | self.poll_handlers(&mut cx)) {
                return;
            }
        }
        panic!("the behaviour and its handlers never come to rest");
    }

    fn poll_behaviour(&mut self, cx: &mut Context<'_>) -> bool {
        let Poll::Ready(event) = self.punching.poll(cx) else {
            return false;
        };
        match event {
            ToSwarm::GenerateEvent(ended) => self.ended.push(ended),
            ToSwarm::Dial { .. } => self.dials += 1,
            ToSwarm::NotifyHandler {
                peer_id,
                handler,
                event,
            } => {
                let id = match handler {
                    NotifyHandler::One(id) => id,
                    NotifyHandler::Any => self.any_connection_of(peer_id),
                };
                let handler = self.connections.get_mut(&id).unwrap().handler.as_mut();
                if let Some(handler) = handler {
                    handler.on_behaviour_event(event);
                }
            }
            ToSwarm::CloseConnection {
                peer_id,
                connection,
            } => {
                for (id, held) in &mut self.connections {
                    held.closed |= held.peer == peer_id
                        && match connection {
                            CloseConnection::One(one) => one == *id,
                            CloseConnection::All => true,
                        };
                }
            }
            other => panic!("nothing for a hole punch to ask: {other:?}"),
        }
        true
    }

    fn any_connection_of(&self, peer: PeerId) -> ConnectionId {
        let found = self.connections.iter().find(|(_, held)| held.peer == peer);
        *found.unwrap().0
    }

    fn poll_handlers(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        for (&id, connection) in &mut self.connections {
            let Some(handler) = &mut connection.handler else {
                continue;
            };
            let Poll::Ready(event) = handler.poll(cx) else {
                continue;
            };
            progressed = true;
            match event {
                ConnectionHandlerEvent::OutboundSubstreamRequest { .. } => connection.streams += 1,
                ConnectionHandlerEvent::NotifyBehaviour(event) => {
                    self.punching
                        .on_connection_handler_event(connection.peer, id, event);
                }
                // The protocols that the handler offers now.
                _ => {}
            }
        }
        progressed
    }
}
