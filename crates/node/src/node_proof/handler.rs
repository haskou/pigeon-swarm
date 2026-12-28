// SPDX-License-Identifier: AGPL-3.0-only
//! The handler of one connection of the public instance (ADR 0034 section
//! 2.4). It wraps the handler of the gated behaviours and owns the
//! [`ClassState`] of the connection:
//!
//! - it offers the inner protocols only as the class allows, at the moment a
//!   stream arrives, and judges every negotiated stream again before the inner
//!   handler sees it;
//! - it holds the outbound requests of the inner handler until the class is
//!   decided, and refuses each one whose protocol the class or the path of the
//!   connection may not open;
//! - on a connection this node dialed, it takes the streams of the peer that
//!   verified this node first and holds them unread until this node's own
//!   exchange verifies (forwarded) or fails (dropped);
//! - it opens the proof stream when this node is the dialer, runs the exchange,
//!   and closes the connection when the deadline passes first.
//!
//! Every class change is reported to the behaviour, which keeps the class of the
//! connection for the node and closes the connection on `Closed`.

use std::{
    collections::VecDeque,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    PeerId,
    futures::{FutureExt as _, future::BoxFuture},
    swarm::{
        ConnectionHandler, ConnectionHandlerEvent, Stream, StreamUpgradeError, SubstreamProtocol,
        handler::{
            ConnectionEvent, DialUpgradeError, FullyNegotiatedInbound, FullyNegotiatedOutbound,
            InboundUpgradeSend, ListenUpgradeError, OutboundUpgradeSend,
        },
    },
};
use pigeon_crypto::node_pow::{NodeProof, PowDifficulty};
use tokio::time::{Instant, Sleep};

use super::{
    class::{ClassState, ConnectionClass, Inbound, Outbound, ProofRole, StreamKind, stream_kind},
    exchange::{self, Outcome},
    upgrade::{Admitted, Dialed, GateInbound, GateOutbound, Listen},
};
use crate::connection_gate::ConnectionPath;

/// What the handler tells the behaviour.
#[derive(Debug)]
pub enum Event<E> {
    /// An event of the inner handler.
    Inner(E),
    /// The class of the connection changed to this one.
    Class(ConnectionClass),
}

/// The open info of an outbound stream.
#[derive(Debug)]
pub enum OpenInfo<I> {
    /// The proof stream of this node as the dialer.
    Proof,
    /// A request of the inner handler.
    Inner(I),
}

/// What the handler needs to know about the other end and to answer it.
#[derive(Debug, Clone, Copy)]
pub struct Remote {
    /// The peer, for the log line of a refusal.
    pub peer: PeerId,
    /// The key of the authenticated remote `PeerId`.
    pub key: [u8; 32],
    /// The difficulty this node requires of the other end.
    pub accepted: PowDifficulty,
    /// This node's own proof, which it sends in the exchange.
    pub own: NodeProof,
}

/// The most steps one `poll` takes before it yields to the executor and asks to be polled again.
/// Every step changes the state of the handler, so a handler always ends in a step that returns;
/// the bound keeps a step that never settles from holding the connection task for ever.
const POLL_STEPS: usize = 32;

/// The one deadline of the connection, from its establishment (ADR 0034
/// section 2.4).
struct Deadline {
    at: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl Deadline {
    fn after(window: Duration) -> Self {
        Self {
            at: Instant::now() + window,
            sleep: None,
        }
    }

    /// Whether the deadline has passed; wakes the task when it does.
    fn passed(&mut self, cx: &mut Context<'_>) -> bool {
        let at = self.at;
        self.sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)))
            .as_mut()
            .poll(cx)
            .is_ready()
    }

    /// The class is decided: the timer is not needed any more.
    fn stop(&mut self) {
        self.sleep = None;
    }
}

type Request<H> = SubstreamProtocol<
    <H as ConnectionHandler>::OutboundProtocol,
    <H as ConnectionHandler>::OutboundOpenInfo,
>;
type Admission<H> =
    Admitted<<<H as ConnectionHandler>::InboundProtocol as InboundUpgradeSend>::Output>;
type Held<H> = (
    <<H as ConnectionHandler>::InboundProtocol as InboundUpgradeSend>::Output,
    <H as ConnectionHandler>::InboundOpenInfo,
);
type HandlerEvent<H> = ConnectionHandlerEvent<
    GateOutbound<<H as ConnectionHandler>::OutboundProtocol>,
    OpenInfo<<H as ConnectionHandler>::OutboundOpenInfo>,
    Event<<H as ConnectionHandler>::ToBehaviour>,
>;

/// The handler of the gated behaviours of one connection of the public instance.
pub struct ProofHandler<H: ConnectionHandler> {
    inner: H,
    state: ClassState,
    reported: ConnectionClass,
    remote: Remote,
    deadline: Deadline,
    /// The proof stream is still to be requested (this node is the dialer).
    opens_proof: bool,
    running: Option<BoxFuture<'static, Outcome>>,
    held: VecDeque<Request<H>>,
    /// Negotiated inbound streams of the peer, unread, until the exchange ends.
    held_inbound: VecDeque<Held<H>>,
    events: VecDeque<Event<H::ToBehaviour>>,
}

impl<H: ConnectionHandler> ProofHandler<H> {
    /// A handler for a connection that was just established, `window` being the
    /// deadline of the exchange.
    #[must_use]
    pub fn new(inner: H, state: ClassState, remote: Remote, window: Duration) -> Self {
        Self {
            inner,
            state,
            reported: state.class(),
            remote,
            deadline: Deadline::after(window),
            opens_proof: Self::opens_proof(state.role()),
            running: None,
            held: VecDeque::new(),
            held_inbound: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    const fn opens_proof(role: ProofRole) -> bool {
        match role {
            ProofRole::Opens => true,
            ProofRole::Answers => false,
        }
    }

    /// The proof role of this end.
    #[must_use]
    pub const fn role(&self) -> ProofRole {
        self.state.role()
    }

    /// Whether the connection runs through a relay.
    #[must_use]
    pub const fn path(&self) -> ConnectionPath {
        self.state.path()
    }

    /// The class of the connection now.
    #[must_use]
    pub const fn class(&self) -> ConnectionClass {
        self.state.class()
    }

    /// Tells the behaviour about a class change, and clears what the new class
    /// cannot keep: a closed connection drops its exchange and its held
    /// streams, a node-class one hands the held streams to the inner handler.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn publish_class(&mut self) {
        let class = self.state.class();
        if class == self.reported {
            return;
        }
        self.reported = class;
        self.events.push_back(Event::Class(class));
        match class {
            ConnectionClass::Closed => {
                self.running = None;
                self.held_inbound.clear();
            }
            ConnectionClass::Node => {
                while let Some((output, info)) = self.held_inbound.pop_front() {
                    self.forward(output, info);
                }
            }
            ConnectionClass::Undecided | ConnectionClass::NodePending | ConnectionClass::Client => {
            }
        }
        for request in std::mem::take(&mut self.held) {
            match self.state.on_outbound(request_kind::<H>(&request)) {
                Outbound::Drop => self.refuse(request),
                Outbound::Open | Outbound::Hold => self.held.push_back(request),
            }
        }
    }

    /// Hands a negotiated inbound stream to the inner handler.
    fn forward(
        &mut self,
        output: <H::InboundProtocol as InboundUpgradeSend>::Output,
        info: H::InboundOpenInfo,
    ) {
        self.inner
            .on_connection_event(ConnectionEvent::FullyNegotiatedInbound(
                FullyNegotiatedInbound {
                    protocol: output,
                    info,
                },
            ));
    }

    /// Tells the inner handler that the stream it asked for will not open.
    fn refuse(&mut self, request: Request<H>) {
        let (_, info) = request.into_upgrade();
        self.inner
            .on_connection_event(ConnectionEvent::DialUpgradeError(DialUpgradeError {
                info,
                error: StreamUpgradeError::NegotiationFailed,
            }));
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn on_outcome(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Verified => self.state.on_proof(true),
            Outcome::Refused(refusal) => {
                // The peer and the kind of refusal, never a byte of the message.
                tracing::debug!(peer = %self.remote.peer, ?refusal, "proof of work refused");
                self.state.on_proof(false);
            }
        }
        self.publish_class();
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn on_inbound(&mut self, admitted: Admission<H>, info: H::InboundOpenInfo) {
        let kind = match &admitted {
            Admitted::Proof(_) => StreamKind::Proof,
            Admitted::Inner { kind, .. } => *kind,
        };
        let fate = self.state.on_inbound(kind);
        self.publish_class();
        match (fate, admitted) {
            (Inbound::Forward, Admitted::Inner { output, .. }) => self.forward(output, info),
            (Inbound::Forward, Admitted::Proof(stream)) => self.start_answering(stream),
            (Inbound::Hold, Admitted::Inner { output, .. }) => {
                self.held_inbound.push_back((output, info));
            }
            // A stream that is not forwarded is dropped here, unread. The proof
            // stream is never held: a dialer does not answer.
            (Inbound::Hold, Admitted::Proof(_))
            | (Inbound::Refuse | Inbound::Close, Admitted::Inner { .. } | Admitted::Proof(_)) => {}
        }
    }

    fn on_outbound_stream(
        &mut self,
        dialed: Dialed<<H::OutboundProtocol as OutboundUpgradeSend>::Output>,
        info: OpenInfo<H::OutboundOpenInfo>,
    ) {
        match (dialed, info) {
            (Dialed::Proof(stream), OpenInfo::Proof) => self.start_asking(stream),
            (Dialed::Inner(output), OpenInfo::Inner(info)) => {
                self.inner
                    .on_connection_event(ConnectionEvent::FullyNegotiatedOutbound(
                        FullyNegotiatedOutbound {
                            protocol: output,
                            info,
                        },
                    ));
            }
            // The upgrade pairs an output with its own info: nothing else exists.
            (Dialed::Proof(_), OpenInfo::Inner(_)) | (Dialed::Inner(_), OpenInfo::Proof) => {}
        }
    }

    /// The listener end: reads the dialer's proof and answers it.
    fn start_answering(&mut self, mut stream: Stream) {
        let Remote {
            key, accepted, own, ..
        } = self.remote;
        self.running =
            Some(async move { exchange::answer(&mut stream, &key, accepted, own).await }.boxed());
    }

    /// The dialer end: sends this node's proof and reads the answer.
    fn start_asking(&mut self, mut stream: Stream) {
        let Remote {
            key, accepted, own, ..
        } = self.remote;
        self.running =
            Some(async move { exchange::ask(&mut stream, &key, accepted, own).await }.boxed());
    }

    /// Closes the connection when the deadline passes before the class is
    /// decided. `true` when the state changed.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn check_deadline(&mut self, cx: &mut Context<'_>) -> bool {
        match self.state.class() {
            ConnectionClass::Undecided | ConnectionClass::NodePending => {
                if self.deadline.passed(cx) && self.state.on_deadline() {
                    tracing::debug!(peer = %self.remote.peer, "proof deadline passed");
                    self.publish_class();
                    return true;
                }
                false
            }
            ConnectionClass::Node | ConnectionClass::Client | ConnectionClass::Closed => {
                self.deadline.stop();
                false
            }
        }
    }

    /// The request for the proof stream, once, when this node is the dialer.
    fn proof_request(&mut self) -> Option<HandlerEvent<H>> {
        if !self.opens_proof {
            return None;
        }
        self.opens_proof = false;
        self.state.on_proof_opened();
        self.publish_class();
        let window = self.deadline.at.saturating_duration_since(Instant::now());
        Some(ConnectionHandlerEvent::OutboundSubstreamRequest {
            protocol: SubstreamProtocol::new(GateOutbound::Proof, OpenInfo::Proof)
                .with_timeout(window),
        })
    }

    /// Runs the exchange one step. `true` when it ended.
    fn poll_exchange(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(running) = self.running.as_mut() else {
            return false;
        };
        let Poll::Ready(outcome) = running.as_mut().poll(cx) else {
            return false;
        };
        self.running = None;
        self.on_outcome(outcome);
        true
    }

    /// Polls the inner handler, and decides the fate of an outbound request.
    /// `Ready(None)` means the request was held or refused: poll again.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn poll_inner(&mut self, cx: &mut Context<'_>) -> Poll<Option<HandlerEvent<H>>> {
        match self.inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol }) => {
                match self.state.on_outbound(request_kind::<H>(&protocol)) {
                    Outbound::Open => Poll::Ready(Some(open::<H>(protocol))),
                    Outbound::Hold => {
                        self.held.push_back(protocol);
                        Poll::Ready(None)
                    }
                    Outbound::Drop => {
                        self.refuse(protocol);
                        Poll::Ready(None)
                    }
                }
            }
            Poll::Ready(event) => Poll::Ready(Some(
                event
                    .map_custom(Event::Inner)
                    .map_protocol(GateOutbound::Inner)
                    .map_outbound_open_info(OpenInfo::Inner),
            )),
        }
    }

    /// The oldest held request, once the class lets it open.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn release_held(&mut self) -> Option<HandlerEvent<H>> {
        let kind = request_kind::<H>(self.held.front()?);
        match self.state.on_outbound(kind) {
            Outbound::Open => self.held.pop_front().map(open::<H>),
            Outbound::Hold | Outbound::Drop => None,
        }
    }
}

/// The kind of the protocols that `request` offers. One that mixes kinds, or names no
/// protocol, is [`StreamKind::Other`], which a relayed connection never opens.
fn request_kind<H: ConnectionHandler>(request: &Request<H>) -> StreamKind {
    let mut kinds = libp2p::swarm::handler::UpgradeInfoSend::protocol_info(request.upgrade())
        .map(|protocol| stream_kind(protocol.as_ref()));
    match kinds.next() {
        Some(first) if kinds.all(|kind| kind == first) => first,
        _ => StreamKind::Other,
    }
}

/// An outbound request of the inner handler as a request of this one.
fn open<H: ConnectionHandler>(request: Request<H>) -> HandlerEvent<H> {
    ConnectionHandlerEvent::OutboundSubstreamRequest {
        protocol: request
            .map_upgrade(GateOutbound::Inner)
            .map_info(OpenInfo::Inner),
    }
}

impl<H: ConnectionHandler> ConnectionHandler for ProofHandler<H> {
    type FromBehaviour = H::FromBehaviour;
    type ToBehaviour = Event<H::ToBehaviour>;
    type InboundProtocol = GateInbound<H::InboundProtocol>;
    type OutboundProtocol = GateOutbound<H::OutboundProtocol>;
    type InboundOpenInfo = H::InboundOpenInfo;
    type OutboundOpenInfo = OpenInfo<H::OutboundOpenInfo>;

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        let protocol = self.inner.listen_protocol();
        let timeout = *protocol.timeout();
        let (upgrade, info) = protocol.into_upgrade();
        SubstreamProtocol::new(GateInbound::new(Listen::of(&self.state), upgrade), info)
            .with_timeout(timeout)
    }

    fn connection_keep_alive(&self) -> bool {
        self.inner.connection_keep_alive()
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<HandlerEvent<H>> {
        for _ in 0..POLL_STEPS {
            if let Some(event) = self.events.pop_front() {
                return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(event));
            }
            if self.check_deadline(cx) {
                continue;
            }
            if let Some(request) = self.proof_request() {
                return Poll::Ready(request);
            }
            if self.poll_exchange(cx) {
                continue;
            }
            match self.poll_inner(cx) {
                Poll::Ready(Some(event)) => return Poll::Ready(event),
                Poll::Ready(None) => continue,
                Poll::Pending => {}
            }
            return match self.release_held() {
                Some(request) => Poll::Ready(request),
                None => Poll::Pending,
            };
        }
        // Too many steps in one poll: yield, and come back at once.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Option<Self::ToBehaviour>> {
        if let Some(event) = self.events.pop_front() {
            return Poll::Ready(Some(event));
        }
        self.inner
            .poll_close(cx)
            .map(|event| event.map(Event::Inner))
    }

    fn on_behaviour_event(&mut self, event: Self::FromBehaviour) {
        self.inner.on_behaviour_event(event);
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
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound { protocol, info }) => {
                self.on_inbound(protocol, info);
            }
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
                protocol,
                info,
            }) => self.on_outbound_stream(protocol, info),
            ConnectionEvent::DialUpgradeError(DialUpgradeError { info, error }) => match info {
                OpenInfo::Proof => {
                    tracing::debug!(peer = %self.remote.peer, "proof stream not opened");
                    self.state.on_proof(false);
                    self.publish_class();
                }
                OpenInfo::Inner(info) => {
                    self.inner
                        .on_connection_event(ConnectionEvent::DialUpgradeError(DialUpgradeError {
                            info,
                            error,
                        }));
                }
            },
            ConnectionEvent::ListenUpgradeError(ListenUpgradeError { info, error }) => {
                self.inner
                    .on_connection_event(ConnectionEvent::ListenUpgradeError(ListenUpgradeError {
                        info,
                        error,
                    }));
            }
            ConnectionEvent::AddressChange(change) => self
                .inner
                .on_connection_event(ConnectionEvent::AddressChange(change)),
            ConnectionEvent::LocalProtocolsChange(change) => self
                .inner
                .on_connection_event(ConnectionEvent::LocalProtocolsChange(change)),
            ConnectionEvent::RemoteProtocolsChange(change) => self
                .inner
                .on_connection_event(ConnectionEvent::RemoteProtocolsChange(change)),
            // The enum is non-exhaustive: an event of a later library version has
            // no meaning to the class, and the inner handler cannot take it here.
            _ => {}
        }
    }
}

#[cfg(test)]
mod kind_tests;
#[cfg(test)]
mod tests;
