// SPDX-License-Identifier: AGPL-3.0-only
//! The handler of one connection: it offers the bulk protocols, passes every
//! inbound stream through the line for a place, and takes a place for every
//! stream it opens. On a connection through a relay it does none of that.

use std::{
    collections::VecDeque,
    convert::Infallible,
    future::{Ready, ready},
    sync::Arc,
    task::{Context, Poll},
};

use libp2p::{
    PeerId, StreamProtocol,
    core::upgrade::{InboundUpgrade, ReadyUpgrade, UpgradeInfo},
    swarm::{
        ConnectionHandler, ConnectionHandlerEvent, ConnectionId, Stream, StreamUpgradeError,
        SubstreamProtocol,
        handler::{
            ConnectionEvent, DialUpgradeError, FullyNegotiatedInbound, FullyNegotiatedOutbound,
        },
    },
};

use super::{
    event::{BulkEvent, OpenFailure},
    inbound::InboundStreams,
    outbound::{OutboundPlace, OutboundPlaces},
    stream::{BulkStream, Side},
};

/// The inbound upgrade of a connection: the bulk protocols it offers. The
/// negotiated stream comes with the protocol that was chosen.
#[derive(Debug, Clone)]
pub struct InboundBulk {
    protocols: Vec<StreamProtocol>,
}

impl UpgradeInfo for InboundBulk {
    type Info = StreamProtocol;
    type InfoIter = std::vec::IntoIter<StreamProtocol>;

    fn protocol_info(&self) -> Self::InfoIter {
        self.protocols.clone().into_iter()
    }
}

impl InboundUpgrade<Stream> for InboundBulk {
    type Output = (Stream, StreamProtocol);
    type Error = Infallible;
    type Future = Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, stream: Stream, protocol: Self::Info) -> Self::Future {
        ready(Ok((stream, protocol)))
    }
}

/// What a handler offers to the other end.
pub(super) struct Offered {
    /// Every bulk protocol.
    pub(super) protocols: Vec<StreamProtocol>,
    /// Those whose streams never wait for a place.
    pub(super) prompt: Vec<StreamProtocol>,
}

/// What the behaviour asks of the handler of one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkCommand {
    /// Open a stream of this protocol.
    Open(StreamProtocol),
    /// Whether the connection stays open while nothing runs on it.
    KeepOpen(bool),
}

/// What a stream that is being negotiated carries: its protocol and its place.
type OpenInfo = (StreamProtocol, OutboundPlace);

type HandlerEvent = ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, OpenInfo, BulkEvent>;

/// The handler of one connection of a bulk behaviour.
pub struct BulkHandler {
    peer: PeerId,
    connection_id: ConnectionId,
    /// The protocols to offer; none on a relayed connection.
    protocols: Vec<StreamProtocol>,
    prompt: Vec<StreamProtocol>,
    relayed: bool,
    keep_open: bool,
    inbound: InboundStreams,
    outbound: Arc<OutboundPlaces>,
    events: VecDeque<HandlerEvent>,
}

impl BulkHandler {
    /// The handler of a connection that is `relayed` or direct.
    pub(super) fn new(
        peer: PeerId,
        connection_id: ConnectionId,
        relayed: bool,
        offered: Offered,
        inbound: InboundStreams,
        outbound: Arc<OutboundPlaces>,
    ) -> Self {
        Self {
            peer,
            connection_id,
            protocols: if relayed {
                Vec::new()
            } else {
                offered.protocols
            },
            prompt: offered.prompt,
            relayed,
            keep_open: false,
            inbound,
            outbound,
            events: VecDeque::new(),
        }
    }

    const fn stream(&self, protocol: StreamProtocol, side: Side) -> BulkStream {
        BulkStream::new(self.peer, self.connection_id, protocol, side)
    }

    fn notify(&mut self, event: BulkEvent) {
        self.events
            .push_back(ConnectionHandlerEvent::NotifyBehaviour(event));
    }

    fn open_failed(&mut self, protocol: StreamProtocol, failure: OpenFailure) {
        self.notify(BulkEvent::OpenFailed {
            peer: self.peer,
            connection_id: self.connection_id,
            protocol,
            failure,
        });
    }

    /// An inbound stream that never waits.
    fn arrived_promptly(&mut self, stream: Stream, protocol: StreamProtocol) {
        let (accepted, has_places) = self.inbound.accept_at_once(stream);
        let stream = self.stream(protocol, Side::Inbound(accepted));
        self.notify(if has_places {
            BulkEvent::Inbound(stream)
        } else {
            BulkEvent::Full(stream)
        });
    }

    fn open(&mut self, protocol: StreamProtocol) {
        if self.relayed {
            self.open_failed(protocol, OpenFailure::Relayed);
            return;
        }
        match self.outbound.try_take() {
            None => self.open_failed(protocol, OpenFailure::ConnectionFull),
            Some(place) => {
                let upgrade = ReadyUpgrade::new(protocol.clone());
                self.events
                    .push_back(ConnectionHandlerEvent::OutboundSubstreamRequest {
                        protocol: SubstreamProtocol::new(upgrade, (protocol, place)),
                    });
            }
        }
    }

    fn dial_failed(&mut self, error: DialUpgradeError<OpenInfo, ReadyUpgrade<StreamProtocol>>) {
        let (protocol, mut place) = error.info;
        let failure = match error.error {
            StreamUpgradeError::NegotiationFailed => {
                place.release();
                OpenFailure::Unsupported
            }
            StreamUpgradeError::Timeout => OpenFailure::TimedOut,
            StreamUpgradeError::Apply(never) => match never {},
            StreamUpgradeError::Io(_) => OpenFailure::Failed,
        };
        self.open_failed(protocol, failure);
    }
}

impl Drop for BulkHandler {
    /// The connection is gone. The inbound streams do the same for themselves.
    fn drop(&mut self) {
        self.outbound.end_with_connection();
    }
}

impl ConnectionHandler for BulkHandler {
    type FromBehaviour = BulkCommand;
    type ToBehaviour = BulkEvent;
    type InboundProtocol = InboundBulk;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = OpenInfo;

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        SubstreamProtocol::new(
            InboundBulk {
                protocols: self.protocols.clone(),
            },
            (),
        )
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<HandlerEvent> {
        if let Some(event) = self.events.pop_front() {
            return Poll::Ready(event);
        }
        self.inbound.poll_accept(cx).map(|(protocol, accepted)| {
            let stream = self.stream(protocol, Side::Inbound(accepted));
            ConnectionHandlerEvent::NotifyBehaviour(BulkEvent::Inbound(stream))
        })
    }

    fn on_behaviour_event(&mut self, command: BulkCommand) {
        match command {
            BulkCommand::Open(protocol) => self.open(protocol),
            BulkCommand::KeepOpen(keep) => self.keep_open = keep,
        }
    }

    fn connection_keep_alive(&self) -> bool {
        self.keep_open
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound {
                protocol: (stream, protocol),
                ..
            }) => {
                // A relayed connection offers nothing, so no stream comes here
                // from one; if one ever does, it is dropped unread.
                if self.relayed {
                    return;
                }
                if self.prompt.contains(&protocol) {
                    self.arrived_promptly(stream, protocol);
                } else {
                    self.inbound.arrived(stream, protocol);
                }
            }
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
                protocol: stream,
                info: (protocol, place),
            }) => {
                let stream = self.stream(protocol, Side::Outbound(stream, place));
                self.notify(BulkEvent::Opened(stream));
            }
            ConnectionEvent::DialUpgradeError(error) => self.dial_failed(error),
            // An inbound upgrade that failed holds no stream, and the enum is
            // non-exhaustive: no other variant changes anything here.
            _ => {}
        }
    }
}
