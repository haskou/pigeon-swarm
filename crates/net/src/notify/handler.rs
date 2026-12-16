// SPDX-License-Identifier: AGPL-3.0-only
//! The handler of one connection: it negotiates the two notify protocols,
//! and counts the connection's streams before a byte of any is read.

use std::{
    collections::VecDeque,
    future::{Ready, ready},
    sync::Arc,
    task::{Context, Poll},
};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol,
    core::upgrade::{InboundUpgrade, ReadyUpgrade, UpgradeInfo},
    swarm::{
        ConnectionHandler, ConnectionHandlerEvent, ConnectionId, Stream, StreamUpgradeError,
        SubstreamProtocol,
        handler::{
            ConnectionEvent, DialUpgradeError, FullyNegotiatedInbound, FullyNegotiatedOutbound,
        },
    },
};
use pigeon_proto::mailbox_v1::notify::{MAX_NOTIFY_STREAMS_PER_CONNECTION, NotifyKind};

use super::{
    NotifyRole,
    event::{NotifyEvent, NotifyStream, OpenFailure},
    slots::{NotifySlot, Slots},
};

/// The inbound upgrade of a notify connection: the protocols the role serves,
/// and the kind that the negotiated id names.
#[derive(Debug, Clone)]
pub struct InboundNotify {
    kinds: Vec<NotifyKind>,
}

impl InboundNotify {
    fn new(role: NotifyRole) -> Self {
        let kinds = match role {
            NotifyRole::Node => NotifyKind::ALL.to_vec(),
            NotifyRole::Client => Vec::new(),
        };
        Self { kinds }
    }
}

impl UpgradeInfo for InboundNotify {
    type Info = StreamProtocol;
    type InfoIter = std::vec::IntoIter<StreamProtocol>;

    fn protocol_info(&self) -> Self::InfoIter {
        self.kinds
            .iter()
            .map(|kind| StreamProtocol::new(kind.protocol_name()))
            .collect::<Vec<_>>()
            .into_iter()
    }
}

/// An id that the upgrade offered and that names no kind: no negotiation can
/// produce it.
#[derive(Debug)]
pub struct UnknownProtocol;

impl InboundUpgrade<Stream> for InboundNotify {
    type Output = (Stream, NotifyKind);
    type Error = UnknownProtocol;
    type Future = Ready<Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, stream: Stream, info: Self::Info) -> Self::Future {
        ready(
            NotifyKind::from_protocol_name(info.as_ref())
                .map(|kind| (stream, kind))
                .ok_or(UnknownProtocol),
        )
    }
}

/// What the owner asks of the handler of one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyCommand {
    /// Open a stream of this kind.
    Open(NotifyKind),
}

type HandlerEvent =
    ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, (NotifyKind, NotifySlot), NotifyEvent>;

/// The handler of one connection of a notify behaviour.
pub struct NotifyHandler {
    role: NotifyRole,
    peer: PeerId,
    connection_id: ConnectionId,
    remote_addr: Multiaddr,
    slots: Arc<Slots>,
    events: VecDeque<HandlerEvent>,
}

impl NotifyHandler {
    pub(super) fn new(
        role: NotifyRole,
        peer: PeerId,
        connection_id: ConnectionId,
        remote_addr: Multiaddr,
    ) -> Self {
        Self {
            role,
            peer,
            connection_id,
            remote_addr,
            slots: Arc::default(),
            events: VecDeque::new(),
        }
    }

    /// The address of the remote end of the connection, as the swarm last told
    /// the handler (it changes when the connection migrates).
    #[must_use]
    pub const fn remote_addr(&self) -> &Multiaddr {
        &self.remote_addr
    }

    fn stream(&self, kind: NotifyKind, stream: Stream, slot: NotifySlot) -> NotifyStream {
        NotifyStream::new(
            kind,
            self.peer,
            self.connection_id,
            self.remote_addr.clone(),
            stream,
            slot,
        )
    }

    fn notify(&mut self, event: NotifyEvent) {
        self.events
            .push_back(ConnectionHandlerEvent::NotifyBehaviour(event));
    }

    fn open_failed(&mut self, kind: NotifyKind, failure: OpenFailure) {
        self.notify(NotifyEvent::OpenFailed {
            peer: self.peer,
            connection_id: self.connection_id,
            kind,
            failure,
        });
    }

    fn inbound(&mut self, stream: Stream, kind: NotifyKind) {
        // The count is made before any byte of the stream is read; a stream
        // over it is dropped here, which closes it.
        match self.slots.try_take(MAX_NOTIFY_STREAMS_PER_CONNECTION) {
            Some(slot) => {
                let stream = self.stream(kind, stream, slot);
                self.notify(NotifyEvent::Inbound(stream));
            }
            None => self.notify(NotifyEvent::SecondStream {
                peer: self.peer,
                connection_id: self.connection_id,
                remote_addr: self.remote_addr.clone(),
                kind,
            }),
        }
    }

    fn outbound(&mut self, stream: Stream, info: (NotifyKind, NotifySlot)) {
        let (kind, slot) = info;
        let stream = self.stream(kind, stream, slot);
        self.notify(NotifyEvent::Opened(stream));
    }

    fn dial_failed(
        &mut self,
        error: DialUpgradeError<(NotifyKind, NotifySlot), ReadyUpgrade<StreamProtocol>>,
    ) {
        let (kind, _slot) = error.info;
        let failure = match error.error {
            StreamUpgradeError::NegotiationFailed => OpenFailure::Unsupported,
            StreamUpgradeError::Timeout => OpenFailure::TimedOut,
            StreamUpgradeError::Apply(never) => match never {},
            StreamUpgradeError::Io(_) => OpenFailure::Failed,
        };
        self.open_failed(kind, failure);
    }
}

impl ConnectionHandler for NotifyHandler {
    type FromBehaviour = NotifyCommand;
    type ToBehaviour = NotifyEvent;
    type InboundProtocol = InboundNotify;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = (NotifyKind, NotifySlot);

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        SubstreamProtocol::new(InboundNotify::new(self.role), ())
    }

    fn poll(&mut self, _cx: &mut Context<'_>) -> Poll<HandlerEvent> {
        match self.events.pop_front() {
            Some(event) => Poll::Ready(event),
            None => Poll::Pending,
        }
    }

    fn on_behaviour_event(&mut self, command: NotifyCommand) {
        let NotifyCommand::Open(kind) = command;
        match self.slots.try_take(MAX_NOTIFY_STREAMS_PER_CONNECTION) {
            None => self.open_failed(kind, OpenFailure::ConnectionFull),
            Some(slot) => self
                .events
                .push_back(ConnectionHandlerEvent::OutboundSubstreamRequest {
                    protocol: SubstreamProtocol::new(
                        ReadyUpgrade::new(StreamProtocol::new(kind.protocol_name())),
                        (kind, slot),
                    ),
                }),
        }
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
                protocol: (stream, kind),
                ..
            }) => self.inbound(stream, kind),
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
                protocol: stream,
                info,
            }) => self.outbound(stream, info),
            ConnectionEvent::DialUpgradeError(error) => self.dial_failed(error),
            ConnectionEvent::AddressChange(change) => {
                self.remote_addr = change.new_address.clone();
            }
            // An inbound upgrade that failed holds no stream, and the protocol
            // lists of the remote end change nothing here; the enum is
            // non-exhaustive, so a variant added later changes nothing either.
            _ => {}
        }
    }
}
