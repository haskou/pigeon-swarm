// SPDX-License-Identifier: AGPL-3.0-only
//! The handler of one connection without a transport (ADR 0034 section 2.4):
//! what it offers, when the proof stream is requested, what happens to the
//! requests of the inner handler, and that the deadline runs from the
//! establishment. The streams themselves are the integration tests'; here the
//! exchange ends by the call of `on_outcome`.

use std::{
    convert::Infallible,
    future::{Ready, ready},
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    Multiaddr, StreamProtocol,
    core::{
        Endpoint,
        upgrade::{InboundUpgrade, ReadyUpgrade, UpgradeInfo},
    },
    futures::task::noop_waker_ref,
    swarm::handler::{AddressChange, ConnectionEvent, DialUpgradeError, ListenUpgradeError},
};
use pigeon_crypto::node_pow::verify_node_proof;

use super::*;
use crate::{
    identity::proof::test_vectors::{FAST_153, FAST_252},
    node_proof::{
        class::{ProofRole, proof_role},
        exchange::Refusal,
    },
};

mod relayed;

const MAILBOX: &str = "/pigeon/mailbox/1";
const IDENTIFY: &str = "/ipfs/id/1.0.0";

/// The inbound upgrade of the probe: one client id and one other id.
#[derive(Clone)]
struct Offers;

impl UpgradeInfo for Offers {
    type Info = StreamProtocol;
    type InfoIter = std::vec::IntoIter<StreamProtocol>;

    fn protocol_info(&self) -> Self::InfoIter {
        vec![StreamProtocol::new(MAILBOX), StreamProtocol::new(IDENTIFY)].into_iter()
    }
}

/// The error of an inbound upgrade of the probe, which the gate must pass on.
#[derive(Debug)]
struct Unwanted;

impl InboundUpgrade<Stream> for Offers {
    type Output = ();
    type Error = Unwanted;
    type Future = Ready<Result<(), Unwanted>>;

    fn upgrade_inbound(self, _: Stream, _: StreamProtocol) -> Self::Future {
        ready(Ok(()))
    }
}

/// An inner handler that offers [`Offers`], asks for one outbound stream at its
/// first poll (as Identify does), and counts the refusals it is told about.
#[derive(Default)]
struct Probe {
    asked: bool,
    refused: usize,
    /// The inbound upgrade errors, address changes it was told about.
    upgrade_errors: usize,
    address_changes: usize,
    /// The inbound streams the handler was handed.
    inbound: usize,
    /// What the inner handler says about keeping the connection open.
    keep_alive: bool,
    /// Reports of the protocols of the remote still to make, after the request (an event that
    /// is no outbound request, as Identify makes them).
    reports_left: usize,
    /// Outbound requests asked for after the first one.
    more_requests: usize,
}

impl ConnectionHandler for Probe {
    type FromBehaviour = Infallible;
    type ToBehaviour = Infallible;
    type InboundProtocol = Offers;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Offers, ()> {
        SubstreamProtocol::new(Offers, ())
    }

    fn connection_keep_alive(&self) -> bool {
        self.keep_alive
    }

    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Option<Infallible>> {
        Poll::Pending
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, (), Infallible>> {
        if self.asked {
            if self.more_requests > 0 {
                self.more_requests -= 1;
                return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                    protocol: SubstreamProtocol::new(
                        ReadyUpgrade::new(StreamProtocol::new(IDENTIFY)),
                        (),
                    ),
                });
            }
            if self.reports_left > 0 {
                self.reports_left -= 1;
                let protocols = std::collections::HashSet::from([StreamProtocol::new(IDENTIFY)]);
                return Poll::Ready(ConnectionHandlerEvent::ReportRemoteProtocols(
                    libp2p::swarm::handler::ProtocolSupport::Added(protocols),
                ));
            }
            return Poll::Pending;
        }
        self.asked = true;
        Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
            protocol: SubstreamProtocol::new(ReadyUpgrade::new(StreamProtocol::new(IDENTIFY)), ()),
        })
    }

    fn on_behaviour_event(&mut self, event: Infallible) {
        match event {}
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<Offers, ReadyUpgrade<StreamProtocol>, (), ()>,
    ) {
        match event {
            ConnectionEvent::DialUpgradeError(_) => self.refused += 1,
            ConnectionEvent::ListenUpgradeError(_) => self.upgrade_errors += 1,
            ConnectionEvent::AddressChange(_) => self.address_changes += 1,
            ConnectionEvent::FullyNegotiatedInbound(_) => self.inbound += 1,
            _ => {}
        }
    }
}

fn remote() -> Remote {
    let own = verify_node_proof(
        &FAST_153.public,
        &FAST_153.floor_proof(),
        PowDifficulty::FLOOR,
    )
    .unwrap();
    Remote {
        peer: FAST_252.peer_id(),
        key: FAST_252.public,
        accepted: PowDifficulty::FLOOR,
        own,
    }
}

fn handler(inbound: bool, role: Endpoint, window: Duration) -> ProofHandler<Probe> {
    ProofHandler::new(
        Probe::default(),
        ClassState::new(inbound, proof_role(role), ConnectionPath::Direct),
        remote(),
        window,
    )
}

fn poll(handler: &mut ProofHandler<Probe>) -> Poll<HandlerEvent<Probe>> {
    handler.poll(&mut Context::from_waker(noop_waker_ref()))
}

fn offered(handler: &ProofHandler<Probe>) -> Vec<String> {
    handler
        .listen_protocol()
        .upgrade()
        .protocol_info()
        .map(|info| info.as_ref().to_owned())
        .collect()
}

fn class_event(event: &Poll<HandlerEvent<Probe>>) -> Option<ConnectionClass> {
    match event {
        Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(Event::Class(class))) => Some(*class),
        _ => None,
    }
}

/// Every class the handler reports until it has nothing more to say.
fn classes_reported(handler: &mut ProofHandler<Probe>) -> Vec<ConnectionClass> {
    let mut classes = Vec::new();
    while let Some(class) = class_event(&poll(handler)) {
        classes.push(class);
    }
    classes
}

#[tokio::test]
async fn an_inbound_connection_offers_the_proof_and_the_client_protocols_only() {
    let handler = handler(true, Endpoint::Listener, Duration::from_secs(5));
    assert_eq!(offered(&handler), ["/pigeon/node-proof/1", MAILBOX]);
}

#[tokio::test]
async fn the_dialers_first_event_is_the_outbound_proof_request() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol }) =
        poll(&mut handler)
    else {
        panic!("the dialer did not request the proof stream first");
    };
    assert!(matches!(protocol.info(), OpenInfo::Proof));
    let ids: Vec<String> = protocol
        .upgrade()
        .protocol_info()
        .map(|info| info.as_ref().to_owned())
        .collect();
    assert_eq!(ids, ["/pigeon/node-proof/1"]);
}

#[tokio::test]
async fn a_dialer_in_its_exchange_is_pending_and_offers_the_streams_it_will_hold() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let _request = poll(&mut handler);
    assert_eq!(handler.class(), ConnectionClass::NodePending);
    assert_eq!(
        classes_reported(&mut handler),
        [ConnectionClass::NodePending]
    );
    // The listener verified this node first and may open Identify before the
    // answer is read, so the streams are taken and held, never refused.
    assert_eq!(offered(&handler), [MAILBOX, IDENTIFY]);
}

fn stream(kind: StreamKind) -> Admission<Probe> {
    Admitted::Inner { kind, output: () }
}

#[tokio::test]
async fn a_dialer_holds_the_inbound_streams_of_a_pending_exchange_and_forwards_them_on_a_verdict() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let _proof_request = poll(&mut handler);
    handler.on_inbound(stream(StreamKind::Other), ());
    handler.on_inbound(stream(StreamKind::Client), ());
    assert_eq!(handler.inner.inbound, 0, "held unread, not forwarded");
    handler.on_outcome(Outcome::Verified);
    assert_eq!(handler.inner.inbound, 2);
    assert!(handler.held_inbound.is_empty());
    // A stream after the verdict goes straight through.
    handler.on_inbound(stream(StreamKind::Other), ());
    assert_eq!(handler.inner.inbound, 3);
}

#[tokio::test]
async fn a_dialer_drops_the_held_inbound_streams_when_the_exchange_is_refused() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let _proof_request = poll(&mut handler);
    handler.on_inbound(stream(StreamKind::Other), ());
    handler.on_outcome(Outcome::Refused(Refusal::Write(
        std::io::ErrorKind::BrokenPipe,
    )));
    assert_eq!(handler.inner.inbound, 0);
    assert!(handler.held_inbound.is_empty());
    handler.on_inbound(stream(StreamKind::Other), ());
    assert_eq!(handler.inner.inbound, 0);
    assert!(handler.held_inbound.is_empty());
}

#[tokio::test]
async fn the_first_client_stream_of_an_undecided_listener_is_forwarded_and_not_held() {
    let mut handler = handler(true, Endpoint::Listener, Duration::from_secs(5));
    handler.on_inbound(stream(StreamKind::Client), ());
    // The client stream made the class and went through.
    assert_eq!(handler.inner.inbound, 1);
    assert!(handler.held_inbound.is_empty());
}

#[tokio::test]
async fn a_listener_of_an_inbound_connection_requests_nothing() {
    let mut handler = handler(true, Endpoint::Listener, Duration::from_secs(5));
    assert!(poll(&mut handler).is_pending());
    assert_eq!(handler.class(), ConnectionClass::Undecided);
}

#[tokio::test]
async fn the_outbound_request_of_the_inner_handler_waits_for_the_node_class() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let _proof_request = poll(&mut handler);
    assert_eq!(
        classes_reported(&mut handler),
        [ConnectionClass::NodePending]
    );
    assert!(poll(&mut handler).is_pending(), "the request is held");
    handler.on_outcome(Outcome::Verified);
    assert_eq!(
        class_event(&poll(&mut handler)),
        Some(ConnectionClass::Node)
    );
    let Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol }) =
        poll(&mut handler)
    else {
        panic!("the held request did not open on the node class");
    };
    assert!(matches!(protocol.info(), OpenInfo::Inner(())));
    assert_eq!(handler.inner.refused, 0);
}

#[tokio::test]
async fn a_refused_exchange_closes_and_tells_the_inner_handler_its_request_will_not_open() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let _proof_request = poll(&mut handler);
    assert!(poll(&mut handler).is_ready(), "the class event");
    assert!(poll(&mut handler).is_pending(), "the inner request is held");
    handler.on_outcome(Outcome::Refused(Refusal::Write(
        std::io::ErrorKind::BrokenPipe,
    )));
    assert_eq!(handler.class(), ConnectionClass::Closed);
    assert_eq!(handler.inner.refused, 1);
    assert_eq!(classes_reported(&mut handler), [ConnectionClass::Closed]);
    assert!(
        poll(&mut handler).is_pending(),
        "nothing opens on a closed connection"
    );
}

#[tokio::test]
async fn a_proof_stream_that_cannot_open_closes_the_connection() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let _proof_request = poll(&mut handler);
    handler.on_connection_event(ConnectionEvent::DialUpgradeError(DialUpgradeError {
        info: OpenInfo::Proof,
        error: StreamUpgradeError::NegotiationFailed,
    }));
    assert_eq!(handler.class(), ConnectionClass::Closed);
}

#[tokio::test]
async fn the_deadline_runs_from_the_establishment_and_closes_an_undecided_connection() {
    let window = Duration::from_millis(100);
    let mut handler = handler(true, Endpoint::Listener, window);
    assert!(poll(&mut handler).is_pending());
    tokio::time::sleep(window * 3).await;
    assert_eq!(classes_reported(&mut handler), [ConnectionClass::Closed]);
}

#[tokio::test]
async fn the_deadline_closes_a_connection_whose_exchange_is_still_running() {
    let window = Duration::from_millis(100);
    let mut handler = handler(false, Endpoint::Dialer, window);
    let _proof_request = poll(&mut handler);
    assert_eq!(handler.class(), ConnectionClass::NodePending);
    tokio::time::sleep(window * 3).await;
    assert_eq!(
        classes_reported(&mut handler),
        [ConnectionClass::NodePending, ConnectionClass::Closed]
    );
    assert_eq!(
        handler.inner.refused, 1,
        "the held request is refused with the close"
    );
}

#[tokio::test]
async fn a_close_by_the_deadline_drops_the_exchange_that_was_still_running() {
    let window = Duration::from_millis(100);
    let mut handler = handler(true, Endpoint::Listener, window);
    // A stream that never ends: the exchange has read 8 bytes and waits.
    handler.running = Some(std::future::pending().boxed());
    tokio::time::sleep(window * 3).await;
    assert_eq!(classes_reported(&mut handler), [ConnectionClass::Closed]);
    assert!(
        handler.running.is_none(),
        "the stalled exchange is still held"
    );
}

#[tokio::test]
async fn a_class_change_that_is_not_a_close_keeps_the_exchange_that_is_running() {
    let mut handler = handler(true, Endpoint::Listener, Duration::from_secs(5));
    handler.running = Some(std::future::pending().boxed());
    assert!(matches!(
        handler.state.on_inbound(StreamKind::Proof),
        Inbound::Forward
    ));
    handler.publish_class();
    assert_eq!(handler.class(), ConnectionClass::NodePending);
    assert!(
        handler.running.is_some(),
        "a class change dropped the exchange"
    );
}

#[tokio::test]
async fn the_timer_of_a_decided_connection_is_dropped() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    while !poll(&mut handler).is_pending() {}
    assert!(
        handler.deadline.sleep.is_some(),
        "an undecided connection has its timer"
    );
    handler.on_outcome(Outcome::Verified);
    while !poll(&mut handler).is_pending() {}
    assert_eq!(handler.class(), ConnectionClass::Node);
    assert!(
        handler.deadline.sleep.is_none(),
        "a node-class connection keeps its timer"
    );
}

#[tokio::test]
async fn a_node_class_connection_is_not_closed_by_the_deadline() {
    let window = Duration::from_millis(100);
    let mut handler = handler(false, Endpoint::Dialer, window);
    let _proof_request = poll(&mut handler);
    handler.on_outcome(Outcome::Verified);
    tokio::time::sleep(window * 3).await;
    let reported = classes_reported(&mut handler);
    assert_eq!(reported.last(), Some(&ConnectionClass::Node));
    assert!(!reported.contains(&ConnectionClass::Closed));
    assert_eq!(handler.class(), ConnectionClass::Node);
    assert_eq!(offered(&handler), [MAILBOX, IDENTIFY]);
}

#[tokio::test]
async fn the_proof_role_of_the_handler_is_the_one_it_was_given() {
    assert_eq!(
        handler(true, Endpoint::Listener, Duration::from_secs(5)).role(),
        ProofRole::Answers
    );
    assert_eq!(
        handler(false, Endpoint::Dialer, Duration::from_secs(5)).role(),
        ProofRole::Opens
    );
}

#[tokio::test]
async fn the_connection_is_kept_open_exactly_when_the_inner_handler_keeps_it() {
    for keep_alive in [true, false] {
        let mut handler = handler(true, Endpoint::Listener, Duration::from_secs(5));
        handler.inner.keep_alive = keep_alive;
        assert_eq!(handler.connection_keep_alive(), keep_alive);
    }
}

#[tokio::test]
async fn an_inbound_upgrade_error_and_an_address_change_reach_the_inner_handler() {
    let mut handler = handler(true, Endpoint::Listener, Duration::from_secs(5));
    handler.on_connection_event(ConnectionEvent::ListenUpgradeError(ListenUpgradeError {
        info: (),
        error: Unwanted,
    }));
    assert_eq!(handler.inner.upgrade_errors, 1);
    let address: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
    handler.on_connection_event(ConnectionEvent::AddressChange(AddressChange {
        new_address: &address,
    }));
    assert_eq!(handler.inner.address_changes, 1);
}

#[tokio::test]
async fn closing_reports_the_class_changes_first_and_then_waits_on_the_inner_handler() {
    let mut handler = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    let mut cx = Context::from_waker(noop_waker_ref());
    let _proof_request = poll(&mut handler);
    handler.on_outcome(Outcome::Refused(Refusal::Write(
        std::io::ErrorKind::BrokenPipe,
    )));
    for class in [ConnectionClass::NodePending, ConnectionClass::Closed] {
        assert!(
            matches!(
                handler.poll_close(&mut cx),
                Poll::Ready(Some(Event::Class(reported))) if reported == class
            ),
            "{class:?}"
        );
    }
    assert!(
        handler.poll_close(&mut cx).is_pending(),
        "the inner handler still has something to say"
    );
}

fn cx() -> Context<'static> {
    Context::from_waker(noop_waker_ref())
}

#[tokio::test]
async fn check_deadline_says_nothing_before_the_deadline_and_closes_at_it() {
    // These call the step itself: a step that always reports a change would spin the poll
    // loop for ever, which no assertion on `poll` could report.
    let mut early = handler(true, Endpoint::Listener, Duration::from_secs(3600));
    assert!(
        !early.check_deadline(&mut cx()),
        "the deadline is an hour away"
    );
    assert_eq!(early.class(), ConnectionClass::Undecided);
    assert!(early.events.is_empty());

    let window = Duration::from_millis(100);
    let mut late = handler(true, Endpoint::Listener, window);
    assert!(
        !late.check_deadline(&mut cx()),
        "the timer starts at the establishment"
    );
    tokio::time::sleep(window * 3).await;
    assert!(late.check_deadline(&mut cx()), "the deadline has passed");
    assert_eq!(late.class(), ConnectionClass::Closed);
    assert!(
        !late.check_deadline(&mut cx()),
        "a closed connection has no deadline left to report"
    );
}

#[tokio::test]
async fn check_deadline_leaves_a_node_class_connection_alone_after_the_deadline() {
    let mut node = handler(false, Endpoint::Dialer, Duration::ZERO);
    node.state.on_proof_opened();
    node.state.on_proof(true);
    assert_eq!(node.class(), ConnectionClass::Node);
    assert!(!node.check_deadline(&mut cx()));
    assert_eq!(node.class(), ConnectionClass::Node);
}

#[tokio::test]
async fn poll_exchange_reports_an_exchange_that_ended_and_only_that() {
    let mut idle = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    assert!(!idle.poll_exchange(&mut cx()), "no exchange is running");

    let mut pending = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    pending.running = Some(std::future::pending::<Outcome>().boxed());
    assert!(
        !pending.poll_exchange(&mut cx()),
        "the exchange has not ended"
    );
    assert!(pending.running.is_some(), "a running exchange is kept");

    let mut done = handler(false, Endpoint::Dialer, Duration::from_secs(5));
    done.state.on_proof_opened();
    done.running = Some(async { Outcome::Verified }.boxed());
    assert!(done.poll_exchange(&mut cx()), "the exchange ended");
    assert!(done.running.is_none());
    assert_eq!(done.class(), ConnectionClass::Node);
    assert!(
        !done.poll_exchange(&mut cx()),
        "an exchange that ended is not reported twice"
    );
}

#[tokio::test]
async fn poll_inner_hands_an_event_of_the_inner_handler_to_the_swarm() {
    let inner = Probe {
        asked: true,
        reports_left: 1,
        ..Probe::default()
    };
    let mut handler = ProofHandler::new(
        inner,
        ClassState::new(true, proof_role(Endpoint::Listener), ConnectionPath::Direct),
        remote(),
        Duration::from_secs(5),
    );
    // The step returns the event itself: a step that answers "poll again" would spin the poll
    // loop for ever.
    let polled = handler.poll_inner(&mut cx());
    assert!(
        matches!(
            polled,
            Poll::Ready(Some(ConnectionHandlerEvent::ReportRemoteProtocols(_)))
        ),
        "the inner event is passed on"
    );
    assert!(handler.poll_inner(&mut cx()).is_pending());
}

/// A waker that counts its wake-ups.
struct CountingWake(std::sync::atomic::AtomicUsize);

impl std::task::Wake for CountingWake {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test]
async fn a_poll_that_has_more_steps_than_its_bound_yields_and_asks_to_be_polled_again() {
    let inner = Probe {
        more_requests: 100,
        ..Probe::default()
    };
    let mut handler = ProofHandler::new(
        inner,
        ClassState::new(true, proof_role(Endpoint::Listener), ConnectionPath::Direct),
        remote(),
        Duration::from_secs(5),
    );
    let counter = std::sync::Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(0)));
    let task_waker = std::task::Waker::from(std::sync::Arc::clone(&counter));
    let mut cx = Context::from_waker(&task_waker);
    // The class is undecided, so each of the 101 requests is held, one step each.
    assert!(handler.poll(&mut cx).is_pending());
    assert_eq!(counter.0.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(
        handler.held.len() < 101,
        "the first poll stopped at its bound"
    );
    // Four more polls hold the rest (32 steps each), a bound that no mutant of a step can loop on.
    for _ in 0..4 {
        assert!(handler.poll(&mut cx).is_pending());
    }
    assert_eq!(handler.held.len(), 101, "every request is held in the end");
    let before = counter.0.load(std::sync::atomic::Ordering::SeqCst);
    assert!(handler.poll(&mut cx).is_pending());
    assert_eq!(
        counter.0.load(std::sync::atomic::Ordering::SeqCst),
        before,
        "a poll that ran out of work asks for no new one"
    );
}
