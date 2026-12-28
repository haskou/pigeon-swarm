// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the gate's connection admission (ADR 0034 section 2.4): the remote
//! `PeerId` is checked before any handler exists, and the proof role comes from
//! the `role_override` argument, not from the direction of the connection. The
//! `NetworkBehaviour` methods are called directly, as the swarm calls them; the
//! inner behaviour is `dummy::Behaviour`, so only the gate decides.

use std::{
    convert::Infallible,
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    Multiaddr, PeerId,
    core::{Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm, dummy,
    },
};
use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};

use super::*;
use crate::{
    identity::proof::test_vectors::{
        FAST_153, FAST_252, IDENTITY_POINT, ORDER_8_POINT, ed25519_peer_id_bytes,
    },
    node_proof::peer_key::PeerKeyRefusal,
};

fn gate() -> NodeProofGate<dummy::Behaviour> {
    gate_over(dummy::Behaviour)
}

fn gate_over<B: NetworkBehaviour>(inner: B) -> NodeProofGate<B> {
    let verdict = verify_node_proof(
        &FAST_252.public,
        &FAST_252.floor_proof(),
        PowDifficulty::FLOOR,
    );
    assert!(verdict.is_ok(), "the own floor proof must verify");
    NodeProofGate::new(
        inner,
        NodeProofPolicy {
            accepted: PowDifficulty::FLOOR,
            deadline: Duration::from_secs(5),
        },
        verdict.unwrap(),
    )
}

fn address() -> Multiaddr {
    "/ip4/127.0.0.1/tcp/4001".parse().unwrap()
}

/// What a refusal of a `PeerId` must be.
type Rule = fn(&PeerKeyRefusal) -> bool;

/// A `PeerId` the gate refuses, with the refusal it must name.
fn bad_peers() -> Vec<(PeerId, Rule)> {
    let mut sha256 = vec![0x12, 0x20];
    sha256.extend_from_slice(&[7_u8; 32]);
    let key = |refusal: &PeerKeyRefusal| matches!(refusal, PeerKeyRefusal::Key(_));
    let length = |refusal: &PeerKeyRefusal| matches!(refusal, PeerKeyRefusal::Length);
    [
        (ed25519_peer_id_bytes(&IDENTITY_POINT), key as Rule),
        (ed25519_peer_id_bytes(&ORDER_8_POINT), key),
        (sha256, length),
    ]
    .into_iter()
    .map(|(bytes, rule)| (PeerId::from_bytes(&bytes).unwrap(), rule))
    .collect()
}

/// That `denied` is the typed refusal of the `PeerId`, not another error.
fn is_peer_key_refusal(denied: Result<impl Sized, ConnectionDenied>, rule: Rule) -> bool {
    match denied
        .err()
        .map(ConnectionDenied::downcast::<PeerKeyRefusal>)
    {
        Some(Ok(refusal)) => rule(&refusal),
        Some(Err(_)) | None => false,
    }
}

#[test]
fn an_inbound_connection_of_a_refused_peer_id_gets_no_handler() {
    let mut gate = gate();
    for (n, (peer, rule)) in bad_peers().into_iter().enumerate() {
        let id = ConnectionId::new_unchecked(n);
        let denied = gate.handle_established_inbound_connection(id, peer, &address(), &address());
        assert!(is_peer_key_refusal(denied, rule), "{peer}");
        assert_eq!(gate.class_of(id), None);
    }
}

#[test]
fn an_outbound_connection_of_a_refused_peer_id_gets_no_handler() {
    let mut gate = gate();
    for (n, (peer, rule)) in bad_peers().into_iter().enumerate() {
        for role in [Endpoint::Dialer, Endpoint::Listener] {
            let denied = gate.handle_established_outbound_connection(
                ConnectionId::new_unchecked(n),
                peer,
                &address(),
                role,
                PortUse::New,
            );
            assert!(is_peer_key_refusal(denied, rule), "{peer} {role:?}");
        }
    }
}

#[test]
fn a_real_peer_id_is_admitted_undecided() {
    let mut gate = gate();
    let peer = FAST_153.peer_id();
    let id = ConnectionId::new_unchecked(1);
    assert!(
        gate.handle_established_inbound_connection(id, peer, &address(), &address())
            .is_ok()
    );
    assert_eq!(gate.class_of(id), Some(ConnectionClass::Undecided));
}

#[test]
fn the_proof_role_comes_from_the_role_override_of_an_outbound_connection() {
    let mut gate = gate();
    let peer = FAST_153.peer_id();
    for (n, (role_override, expected)) in [
        (Endpoint::Dialer, ProofRole::Opens),
        (Endpoint::Listener, ProofRole::Answers),
    ]
    .into_iter()
    .enumerate()
    {
        let handler = gate
            .handle_established_outbound_connection(
                ConnectionId::new_unchecked(10 + n),
                peer,
                &address(),
                role_override,
                PortUse::Reuse,
            )
            .ok();
        assert!(handler.is_some(), "{role_override:?}");
        assert_eq!(handler.unwrap().role(), expected, "{role_override:?}");
    }
}

#[test]
fn an_inbound_connection_answers() {
    let mut gate = gate();
    let peer = FAST_153.peer_id();
    let handler = gate
        .handle_established_inbound_connection(
            ConnectionId::new_unchecked(20),
            peer,
            &address(),
            &address(),
        )
        .ok();
    assert!(handler.is_some());
    assert_eq!(handler.unwrap().role(), ProofRole::Answers);
}

#[test]
fn a_handler_knows_a_circuit_by_the_local_address_inbound_and_by_the_dialed_one_outbound() {
    let mut gate = gate();
    let peer = FAST_153.peer_id();
    let circuit: Multiaddr = format!("/ip4/203.0.114.7/tcp/4001/p2p/{peer}/p2p-circuit")
        .parse()
        .unwrap();
    let mut path = |id, came_in, at: &Multiaddr| {
        let id = ConnectionId::new_unchecked(id);
        let handler = if came_in {
            gate.handle_established_inbound_connection(id, peer, at, &address())
        } else {
            gate.handle_established_outbound_connection(
                id,
                peer,
                at,
                Endpoint::Dialer,
                PortUse::New,
            )
        };
        handler.unwrap().path()
    };

    assert_eq!(path(30, true, &circuit), ConnectionPath::Relayed);
    assert_eq!(path(31, false, &circuit), ConnectionPath::Relayed);
    assert_eq!(path(32, true, &address()), ConnectionPath::Direct);
    assert_eq!(path(33, false, &address()), ConnectionPath::Direct);
}

/// An inner behaviour that refuses every pending inbound connection and adds
/// one address to every pending outbound one: what the gate must pass on. It
/// counts the established connections that reach it.
#[derive(Default)]
struct Hooks {
    established: usize,
}

fn hook_address() -> Multiaddr {
    "/ip4/10.0.0.7/tcp/4002".parse().unwrap()
}

impl NetworkBehaviour for Hooks {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        Err(ConnectionDenied::new(std::io::Error::other(
            "inner refusal",
        )))
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.established += 1;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: Option<PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        Ok(vec![hook_address()])
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.established += 1;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[test]
fn the_refusal_of_the_inner_behaviour_before_the_handshake_is_the_gates() {
    let mut gate = gate_over(Hooks::default());
    let verdict = gate.handle_pending_inbound_connection(
        ConnectionId::new_unchecked(0),
        &address(),
        &address(),
    );
    assert!(
        verdict.is_err(),
        "the gate dropped the refusal of the inner behaviour"
    );
}

#[test]
fn the_addresses_the_inner_behaviour_adds_to_a_dial_reach_the_swarm() {
    let mut gate = gate_over(Hooks::default());
    let addresses = gate
        .handle_pending_outbound_connection(
            ConnectionId::new_unchecked(0),
            None,
            &[address()],
            Endpoint::Dialer,
        )
        .unwrap();
    assert_eq!(addresses, vec![hook_address()]);
}

#[test]
fn the_inner_behaviour_never_sees_a_connection_of_a_refused_peer_id() {
    // The check comes first: a refused `PeerId` must not make the inner
    // behaviour build a handler (and keep state) for a connection that dies.
    let mut gate = gate_over(Hooks::default());
    for (n, (peer, _)) in bad_peers().into_iter().enumerate() {
        let id = ConnectionId::new_unchecked(n);
        assert!(
            gate.handle_established_inbound_connection(id, peer, &address(), &address())
                .is_err()
        );
        for role in [Endpoint::Dialer, Endpoint::Listener] {
            assert!(
                gate.handle_established_outbound_connection(
                    id,
                    peer,
                    &address(),
                    role,
                    PortUse::New
                )
                .is_err()
            );
        }
    }
    assert_eq!(gate.inner().established, 0);
    // The same inner behaviour does see a real `PeerId`, so the count is live.
    let peer = FAST_153.peer_id();
    let id = ConnectionId::new_unchecked(99);
    assert!(
        gate.handle_established_inbound_connection(id, peer, &address(), &address())
            .is_ok()
    );
    assert_eq!(gate.inner().established, 1);
}

/// What the gate emits.
type Emitted = ToSwarm<GateEvent<Infallible>, THandlerInEvent<NodeProofGate<dummy::Behaviour>>>;

/// What `gate.poll` returns now, with a context that never wakes.
fn polled(gate: &mut NodeProofGate<dummy::Behaviour>) -> Poll<Emitted> {
    gate.poll(&mut Context::from_waker(std::task::Waker::noop()))
}

fn established(gate: &mut NodeProofGate<dummy::Behaviour>, id: ConnectionId) -> PeerId {
    let peer = FAST_153.peer_id();
    gate.handle_established_inbound_connection(id, peer, &address(), &address())
        .unwrap();
    peer
}

#[test]
fn a_connection_that_becomes_a_node_is_announced_once() {
    let mut gate = gate();
    let id = ConnectionId::new_unchecked(1);
    let peer = established(&mut gate, id);
    assert!(
        polled(&mut gate).is_pending(),
        "nothing is announced before the proof"
    );

    gate.on_connection_handler_event(peer, id, Event::Class(ConnectionClass::NodePending));
    assert!(polled(&mut gate).is_pending(), "a pending proof is no node");
    gate.on_connection_handler_event(peer, id, Event::Class(ConnectionClass::Node));

    match polled(&mut gate) {
        Poll::Ready(ToSwarm::GenerateEvent(GateEvent::NodeVerified {
            peer: announced,
            connection,
        })) => assert_eq!((announced, connection), (peer, id)),
        other => panic!("expected the announcement, got {}", describe(&other)),
    }
    gate.on_connection_handler_event(peer, id, Event::Class(ConnectionClass::Node));
    assert!(
        polled(&mut gate).is_pending(),
        "the same class again is no second event"
    );
}

#[test]
fn a_client_connection_is_never_announced_as_a_node() {
    let mut gate = gate();
    let id = ConnectionId::new_unchecked(2);
    let peer = established(&mut gate, id);

    gate.on_connection_handler_event(peer, id, Event::Class(ConnectionClass::Client));

    assert!(polled(&mut gate).is_pending());
}

#[test]
fn an_announcement_of_a_connection_that_closed_before_the_poll_is_dropped() {
    let mut gate = gate();
    let id = ConnectionId::new_unchecked(3);
    let peer = established(&mut gate, id);
    gate.on_connection_handler_event(peer, id, Event::Class(ConnectionClass::Node));

    gate.on_swarm_event(FromSwarm::ConnectionClosed(
        libp2p::swarm::behaviour::ConnectionClosed {
            peer_id: peer,
            connection_id: id,
            endpoint: &libp2p::core::ConnectedPoint::Listener {
                local_addr: address(),
                send_back_addr: address(),
            },
            cause: None,
            remaining_established: 0,
        },
    ));

    assert!(polled(&mut gate).is_pending());
}

fn describe<T>(poll: &Poll<T>) -> &'static str {
    if poll.is_ready() {
        "another event"
    } else {
        "nothing"
    }
}
