// SPDX-License-Identifier: AGPL-3.0-only
//! Two gated swarms that both open an outbound node stream at once (ADR 0034
//! section 2.4, "The class is a state of the connection handler"). The listener
//! verifies the dialer first and may open its stream before the dialer has read
//! the listener's answer, so the dialer must take that stream and hold it until
//! its own exchange has verified, not refuse it: a refusal fails the first
//! Identify of an honest peer, and the listener does not retry it.
//!
//! Each round connects a fresh pair, because whether the stream arrives before
//! the answer is a race between two connection tasks; the rounds make the race
//! certain to be met in the old behaviour, and each must end with both sides
//! holding both streams.

use std::{
    collections::VecDeque,
    convert::Infallible,
    task::{Context, Poll},
    time::Duration,
};

use clap::Parser as _;
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    core::{Endpoint, transport::PortUse, upgrade::ReadyUpgrade},
    futures::StreamExt as _,
    noise,
    swarm::{
        ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId, FromSwarm,
        NetworkBehaviour, SubstreamProtocol, SwarmEvent, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm, handler::ConnectionEvent,
    },
    tcp, yamux,
};
use pigeon_crypto::node_pow::{PowDifficulty, verify_node_proof};
use pigeon_node::{
    config::Config,
    node_proof::{GateEvent, NodeProofGate},
};

use crate::common::{
    WAIT,
    proof_peer::{FAST_153, FAST_252, FastKey, Wire},
};

/// A protocol of the node class that no client protocol shares an id with.
const NODE_STREAM: &str = "/test/node-stream/1";
/// Connections made per wire: enough that the stream beats the answer in the
/// old behaviour on every host that was tried.
const ROUNDS: usize = 12;

/// What a handler saw of the stream it opened and of the one it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Opened,
    Accepted,
    Refused,
}

#[derive(Default)]
struct Streamer {
    pending: VecDeque<Seen>,
}

#[derive(Default)]
struct StreamHandler {
    asked: bool,
    seen: VecDeque<Seen>,
}

impl ConnectionHandler for StreamHandler {
    type FromBehaviour = Infallible;
    type ToBehaviour = Seen;
    type InboundProtocol = ReadyUpgrade<StreamProtocol>;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        SubstreamProtocol::new(ReadyUpgrade::new(StreamProtocol::new(NODE_STREAM)), ())
    }

    fn connection_keep_alive(&self) -> bool {
        true
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), Seen>> {
        if !self.asked {
            self.asked = true;
            return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                protocol: SubstreamProtocol::new(
                    ReadyUpgrade::new(StreamProtocol::new(NODE_STREAM)),
                    (),
                ),
            });
        }
        match self.seen.pop_front() {
            Some(seen) => Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(seen)),
            None => Poll::Pending,
        }
    }

    fn on_behaviour_event(&mut self, event: Infallible) {
        match event {}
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
            ConnectionEvent::FullyNegotiatedInbound(_) => self.seen.push_back(Seen::Accepted),
            ConnectionEvent::FullyNegotiatedOutbound(_) => self.seen.push_back(Seen::Opened),
            ConnectionEvent::DialUpgradeError(_) => self.seen.push_back(Seen::Refused),
            _ => {}
        }
    }
}

impl NetworkBehaviour for Streamer {
    type ConnectionHandler = StreamHandler;
    type ToSwarm = Seen;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(StreamHandler::default())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(StreamHandler::default())
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.pending.push_back(event);
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Seen, THandlerInEvent<Self>>> {
        match self.pending.pop_front() {
            Some(seen) => Poll::Ready(ToSwarm::GenerateEvent(seen)),
            None => Poll::Pending,
        }
    }
}

fn gated(key: &FastKey, wire: Wire) -> Swarm<NodeProofGate<Streamer>> {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    let own = verify_node_proof(&key.public, &key.floor_proof(), PowDifficulty::FLOOR).unwrap();
    let policy = config.node_proof_policy().unwrap();
    let builder = SwarmBuilder::with_existing_identity(key.keypair()).with_tokio();
    let gate = move |_: &_| NodeProofGate::new(Streamer::default(), policy, own);
    let idle =
        |cfg: libp2p::swarm::Config| cfg.with_idle_connection_timeout(Duration::from_secs(30));
    match wire {
        Wire::Tcp => builder
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(gate)
            .unwrap()
            .with_swarm_config(idle)
            .build(),
        Wire::Quic => builder
            .with_quic()
            .with_behaviour(gate)
            .unwrap()
            .with_swarm_config(idle)
            .build(),
    }
}

/// The address `swarm` listens on once it does.
async fn listen(swarm: &mut Swarm<NodeProofGate<Streamer>>, wire: Wire) -> Multiaddr {
    let address = match wire {
        Wire::Tcp => "/ip4/127.0.0.1/tcp/0",
        Wire::Quic => "/ip4/127.0.0.1/udp/0/quic-v1",
    };
    swarm.listen_on(address.parse().unwrap()).unwrap();
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            return address;
        }
    }
}

/// What each side saw when both have seen their two streams or `WAIT` passed.
async fn both_open_streams(wire: Wire) -> (Vec<Seen>, Vec<Seen>) {
    let mut dialer = gated(&FAST_252, wire);
    let mut listener = gated(&FAST_153, wire);
    let address = listen(&mut listener, wire).await;
    dialer.dial(address).unwrap();
    let (mut from_dialer, mut from_listener) = (Vec::new(), Vec::new());
    let _ = tokio::time::timeout(WAIT, async {
        while from_dialer.len() < 2 || from_listener.len() < 2 {
            tokio::select! {
                event = dialer.select_next_some() => {
                    if let SwarmEvent::Behaviour(GateEvent::Inner(seen)) = event { from_dialer.push(seen); }
                }
                event = listener.select_next_some() => {
                    if let SwarmEvent::Behaviour(GateEvent::Inner(seen)) = event { from_listener.push(seen); }
                }
            }
        }
    })
    .await;
    (from_dialer, from_listener)
}

async fn every_round_gives_both_sides_both_streams(wire: Wire) {
    for round in 0..ROUNDS {
        let (from_dialer, from_listener) = both_open_streams(wire).await;
        for (side, seen) in [("dialer", from_dialer), ("listener", from_listener)] {
            assert!(
                seen.contains(&Seen::Opened) && seen.contains(&Seen::Accepted),
                "round {round}: the {side} saw {seen:?}, not its own stream and the peer's"
            );
            assert!(
                !seen.contains(&Seen::Refused),
                "round {round}: the {side} had its stream refused"
            );
        }
    }
}

#[tokio::test]
async fn two_gated_swarms_that_open_streams_at_once_get_both_on_tcp() {
    every_round_gives_both_sides_both_streams(Wire::Tcp).await;
}

#[tokio::test]
async fn two_gated_swarms_that_open_streams_at_once_get_both_on_quic() {
    every_round_gives_both_sides_both_streams(Wire::Quic).await;
}
