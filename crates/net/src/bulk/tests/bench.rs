// SPDX-License-Identifier: AGPL-3.0-only
//! One behaviour and the handler of one connection without a swarm, for what a
//! swarm on the memory transport cannot show: the address of a relay and a
//! negotiation that fails.

use std::{
    collections::VecDeque,
    task::{Context, Poll, Waker},
};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol,
    core::{Endpoint, transport::PortUse, upgrade::UpgradeInfo as _},
    swarm::{
        ConnectionHandler, ConnectionHandlerEvent, ConnectionId, NetworkBehaviour,
        StreamUpgradeError, ToSwarm,
        handler::{ConnectionEvent, DialUpgradeError, OutboundUpgradeSend},
    },
};

use super::{
    super::{BulkBehaviour, BulkEvent, BulkHandler, BulkLimits, OpenFailure, RelayPlaces},
    OTHER_PROTOCOL, PROTOCOL,
};

/// How a connection was made.
#[derive(Debug, Clone)]
pub(super) enum Made {
    /// The remote end dialed: our address, then its address.
    Inbound(Multiaddr, Multiaddr),
    /// We dialed this address, in this role.
    Outbound(Multiaddr, Endpoint),
}

/// What an `open` led to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asked {
    /// The handler asked the swarm for a stream.
    ForAStream,
    /// The owner was told of a failure.
    Failed(OpenFailure),
}

type Outbound = <BulkHandler as ConnectionHandler>::OutboundProtocol;
type OpenInfo = <BulkHandler as ConnectionHandler>::OutboundOpenInfo;
type OpenError = StreamUpgradeError<<Outbound as OutboundUpgradeSend>::Error>;

pub(super) struct Bench {
    behaviour: BulkBehaviour,
    handler: BulkHandler,
    peer: PeerId,
    connection: ConnectionId,
    /// The streams that the handler asked for and that are not negotiated yet.
    requests: VecDeque<OpenInfo>,
}

impl Bench {
    pub(super) fn new(limits: BulkLimits, made: &Made) -> Self {
        let mut behaviour = BulkBehaviour::new(vec![PROTOCOL, OTHER_PROTOCOL], limits);
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(1);
        let handler = match made {
            Made::Inbound(local, remote) => {
                behaviour.handle_established_inbound_connection(connection, peer, local, remote)
            }
            Made::Outbound(address, role) => behaviour.handle_established_outbound_connection(
                connection,
                peer,
                address,
                *role,
                PortUse::Reuse,
            ),
        }
        .expect("a handler for every connection");
        Self {
            behaviour,
            handler,
            peer,
            connection,
            requests: VecDeque::new(),
        }
    }

    /// The protocols that the remote end is offered.
    pub(super) fn offered(&self) -> Vec<StreamProtocol> {
        self.handler
            .listen_protocol()
            .upgrade()
            .protocol_info()
            .collect()
    }

    /// Asks for a stream and says what came of it, in order.
    pub(super) fn open(&mut self) -> Vec<Asked> {
        self.behaviour
            .open_stream(self.peer, self.connection, PROTOCOL);
        self.run()
    }

    /// The owner says whether the connection stays open.
    pub(super) fn keep_open(&mut self, keep: bool) {
        self.behaviour.keep_open(self.peer, self.connection, keep);
        assert_eq!(self.run(), []);
    }

    pub(super) const fn handler(&self) -> &BulkHandler {
        &self.handler
    }

    /// Takes places of this connection for a relay.
    pub(super) fn take_for_relay(&self, places: usize) -> Option<RelayPlaces> {
        self.behaviour.take_for_relay(self.connection, places)
    }

    /// The oldest negotiation that is under way fails.
    pub(super) fn fail(&mut self, error: OpenError) -> Vec<Asked> {
        let info = self.requests.pop_front().expect("a stream asked for");
        self.handler
            .on_connection_event(ConnectionEvent::DialUpgradeError(DialUpgradeError {
                info,
                error,
            }));
        self.run()
    }

    /// Carries messages between the behaviour and the handler until neither has
    /// one, as the swarm does.
    pub(super) fn run(&mut self) -> Vec<Asked> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut asked = Vec::new();
        loop {
            match self.behaviour.poll(&mut cx) {
                Poll::Ready(ToSwarm::NotifyHandler { event, .. }) => {
                    self.handler.on_behaviour_event(event);
                    continue;
                }
                Poll::Ready(ToSwarm::GenerateEvent(BulkEvent::OpenFailed { failure, .. })) => {
                    asked.push(Asked::Failed(failure));
                    continue;
                }
                Poll::Ready(other) => panic!("{other:?}"),
                Poll::Pending => {}
            }
            match self.handler.poll(&mut cx) {
                Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol }) => {
                    let (_, info) = protocol.into_upgrade();
                    self.requests.push_back(info);
                    asked.push(Asked::ForAStream);
                }
                Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(event)) => self
                    .behaviour
                    .on_connection_handler_event(self.peer, self.connection, event),
                Poll::Ready(_) => panic!("an event that no bulk handler sends"),
                Poll::Pending => return asked,
            }
        }
    }
}
