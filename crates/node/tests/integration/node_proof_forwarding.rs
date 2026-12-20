// SPDX-License-Identifier: AGPL-3.0-only
//! What the gate passes on to the behaviours it wraps: two gated swarms with
//! real proofs connect over TCP, and a recording behaviour inside them hears
//! the changes of the protocols of the connection. The gate changes the
//! protocols it offers when the class of the connection changes, and Identify
//! and every other handler learn the protocols of the remote through the
//! events that the swarm hands to the gate; a gate that dropped them would
//! leave the wrapped behaviours blind.

use std::{
    collections::{HashSet, VecDeque},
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
        THandlerOutEvent, ToSwarm,
        handler::{ConnectionEvent, ProtocolSupport},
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
    proof_peer::{FAST_153, FAST_252, FastKey},
};

/// A client protocol, which both classes offer.
const MAILBOX: &str = "/pigeon/mailbox/1";
/// A protocol the recording handlers tell the swarm the remote supports.
const REMOTE_PROTOCOL: &str = "/test/remote-only/1";

/// What a recording handler learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Heard {
    LocalProtocolsChange,
    RemoteProtocolsChange,
}

#[derive(Default)]
struct Recorder {
    heard: VecDeque<Heard>,
}

#[derive(Default)]
struct RecordingHandler {
    reported: bool,
    heard: VecDeque<Heard>,
}

impl ConnectionHandler for RecordingHandler {
    type FromBehaviour = Infallible;
    type ToBehaviour = Heard;
    type InboundProtocol = ReadyUpgrade<StreamProtocol>;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        SubstreamProtocol::new(ReadyUpgrade::new(StreamProtocol::new(MAILBOX)), ())
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), Heard>> {
        if !self.reported {
            self.reported = true;
            let protocols = HashSet::from([StreamProtocol::new(REMOTE_PROTOCOL)]);
            return Poll::Ready(ConnectionHandlerEvent::ReportRemoteProtocols(
                ProtocolSupport::Added(protocols),
            ));
        }
        match self.heard.pop_front() {
            Some(heard) => Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(heard)),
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
            ConnectionEvent::LocalProtocolsChange(_) => {
                self.heard.push_back(Heard::LocalProtocolsChange);
            }
            ConnectionEvent::RemoteProtocolsChange(_) => {
                self.heard.push_back(Heard::RemoteProtocolsChange);
            }
            _ => {}
        }
    }
}

impl NetworkBehaviour for Recorder {
    type ConnectionHandler = RecordingHandler;
    type ToSwarm = Heard;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(RecordingHandler::default())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(RecordingHandler::default())
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.heard.push_back(event);
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Heard, THandlerInEvent<Self>>> {
        match self.heard.pop_front() {
            Some(heard) => Poll::Ready(ToSwarm::GenerateEvent(heard)),
            None => Poll::Pending,
        }
    }
}

/// A swarm of the public instance's gate around a recorder, with the floor
/// proof of `key`.
fn gated(key: &FastKey) -> Swarm<NodeProofGate<Recorder>> {
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    let own = verify_node_proof(&key.public, &key.floor_proof(), PowDifficulty::FLOOR).unwrap();
    let policy = config.node_proof_policy().unwrap();
    SwarmBuilder::with_existing_identity(key.keypair())
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| NodeProofGate::new(Recorder::default(), policy, own))
        .unwrap()
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(30)))
        .build()
}

#[tokio::test]
async fn the_wrapped_behaviours_hear_the_protocol_changes_of_a_node_class_connection() {
    let mut dialer = gated(&FAST_252);
    let mut listener = gated(&FAST_153);
    listener
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = listener.select_next_some().await {
            break address;
        }
    };
    dialer.dial(address).unwrap();

    let mut heard = HashSet::new();
    let both = tokio::time::timeout(WAIT, async {
        while heard.len() < 2 {
            tokio::select! {
                event = dialer.select_next_some() => {
                    if let SwarmEvent::Behaviour(GateEvent::Inner(event)) = event {
                        heard.insert(event);
                    }
                }
                _ = listener.select_next_some() => {}
            }
        }
    })
    .await;
    assert!(
        both.is_ok(),
        "the recorder heard only {heard:?} of the local and the remote protocol change"
    );
}
