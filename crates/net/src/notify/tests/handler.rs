// SPDX-License-Identifier: AGPL-3.0-only
//! The handler of one connection without a swarm: the requests it makes, the
//! places it counts, and what it tells the owner when a negotiation fails or the
//! connection changes address.

use std::task::{Context, Poll, Waker};

use libp2p::core::upgrade::UpgradeInfo as _;
use libp2p::{
    Multiaddr, PeerId, StreamProtocol,
    core::upgrade::ReadyUpgrade,
    swarm::{
        ConnectionHandler, ConnectionHandlerEvent, ConnectionId, StreamUpgradeError,
        handler::{AddressChange, ConnectionEvent, DialUpgradeError},
    },
};
use pigeon_proto::mailbox_v1::notify::NotifyKind;

use super::super::{
    NotifyCommand, NotifyEvent, NotifyHandler, NotifyRole, NotifySlot, OpenFailure,
};

type Event =
    ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, (NotifyKind, NotifySlot), NotifyEvent>;

fn handler(role: NotifyRole) -> NotifyHandler {
    NotifyHandler::new(
        role,
        PeerId::random(),
        ConnectionId::new_unchecked(7),
        "/ip4/10.0.0.1/tcp/4001".parse().unwrap(),
    )
}

fn next(handler: &mut NotifyHandler) -> Option<Event> {
    match handler.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(event) => Some(event),
        Poll::Pending => None,
    }
}

/// The slot that rides on the request for a stream, taken out of `event`.
fn requested(event: Event, expected: NotifyKind) -> NotifySlot {
    match event {
        ConnectionHandlerEvent::OutboundSubstreamRequest { protocol } => {
            let (upgrade, (kind, slot)) = protocol.into_upgrade();
            assert_eq!(kind, expected);
            drop(upgrade);
            slot
        }
        other => panic!("{other:?}"),
    }
}

fn open_failure(event: Option<Event>) -> (NotifyKind, OpenFailure, ConnectionId) {
    match event {
        Some(ConnectionHandlerEvent::NotifyBehaviour(NotifyEvent::OpenFailed {
            kind,
            failure,
            connection_id,
            ..
        })) => (kind, failure, connection_id),
        other => panic!("{other:?}"),
    }
}

fn dial_error(
    kind: NotifyKind,
    slot: NotifySlot,
    error: StreamUpgradeError<std::convert::Infallible>,
) -> ConnectionEvent<
    'static,
    super::super::InboundNotify,
    ReadyUpgrade<StreamProtocol>,
    (),
    (NotifyKind, NotifySlot),
> {
    ConnectionEvent::DialUpgradeError(DialUpgradeError {
        info: (kind, slot),
        error,
    })
}

#[test]
fn an_open_command_asks_for_a_stream_of_that_protocol_and_holds_the_place() {
    let mut handler = handler(NotifyRole::Client);
    handler.on_behaviour_event(NotifyCommand::Open(NotifyKind::Intro));
    let event = next(&mut handler).expect("a request");
    let ConnectionHandlerEvent::OutboundSubstreamRequest { protocol } = &event else {
        panic!("{event:?}");
    };
    assert_eq!(
        protocol
            .upgrade()
            .protocol_info()
            .next()
            .map(|name| name.as_ref().to_owned()),
        Some("/pigeon/intro-notify/1".to_owned())
    );
    let _slot = requested(event, NotifyKind::Intro);
    handler.on_behaviour_event(NotifyCommand::Open(NotifyKind::Mailbox));
    let (kind, failure, connection) = open_failure(next(&mut handler));
    assert_eq!(
        (kind, failure, connection),
        (
            NotifyKind::Mailbox,
            OpenFailure::ConnectionFull,
            ConnectionId::new_unchecked(7)
        )
    );
    assert!(
        next(&mut handler).is_none(),
        "a full connection sends no request"
    );
}

#[test]
fn a_failed_negotiation_gives_the_place_back_and_says_why() {
    let cases = [
        (
            StreamUpgradeError::NegotiationFailed,
            OpenFailure::Unsupported,
        ),
        (StreamUpgradeError::Timeout, OpenFailure::TimedOut),
        (
            StreamUpgradeError::Io(std::io::ErrorKind::BrokenPipe.into()),
            OpenFailure::Failed,
        ),
    ];
    for (error, expected) in cases {
        let mut handler = handler(NotifyRole::Client);
        handler.on_behaviour_event(NotifyCommand::Open(NotifyKind::Mailbox));
        let slot = requested(next(&mut handler).expect("a request"), NotifyKind::Mailbox);
        handler.on_connection_event(dial_error(NotifyKind::Mailbox, slot, error));
        let (kind, failure, _) = open_failure(next(&mut handler));
        assert_eq!((kind, failure), (NotifyKind::Mailbox, expected));
        handler.on_behaviour_event(NotifyCommand::Open(NotifyKind::Intro));
        requested(
            next(&mut handler).expect("a second request"),
            NotifyKind::Intro,
        );
    }
}

#[test]
fn an_address_change_replaces_the_remote_address() {
    let mut handler = handler(NotifyRole::Node);
    let moved: Multiaddr = "/ip4/10.0.0.2/udp/4001/quic-v1".parse().unwrap();
    assert_eq!(handler.remote_addr().to_string(), "/ip4/10.0.0.1/tcp/4001");
    handler.on_connection_event(ConnectionEvent::AddressChange(AddressChange {
        new_address: &moved,
    }));
    assert_eq!(handler.remote_addr(), &moved);
}

#[test]
fn a_node_offers_both_protocols_and_a_client_offers_none() {
    let offered = |role| {
        let mut names: Vec<String> = handler(role)
            .listen_protocol()
            .upgrade()
            .protocol_info()
            .map(|protocol| protocol.as_ref().to_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        offered(NotifyRole::Node),
        ["/pigeon/intro-notify/1", "/pigeon/mailbox-notify/1"]
    );
    assert_eq!(offered(NotifyRole::Client), Vec::<String>::new());
}
