// SPDX-License-Identifier: AGPL-3.0-only
//! The streams that a relay needs on a connection are paid with the bulk places of that
//! connection, so a full connection carries both and stays inside its stream limit (ADR
//! 0009 section 2.8). A relay, its guest and a peer of the guest run over real TCP, with the
//! smallest stream limit that has four bulk places.

use std::{
    future::poll_fn,
    sync::{Arc, atomic::AtomicU64},
    task::Poll,
    time::{Duration, Instant},
};

use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    core::ConnectedPoint,
    futures::StreamExt as _,
    identify,
    multiaddr::Protocol,
    relay,
    swarm::{ConnectionId, NetworkBehaviour, SwarmEvent, dial_opts::DialOpts},
    tcp, tls,
};
use pigeon_net::{
    bulk::{BulkBehaviour, BulkEvent, BulkLimits, BulkStream, RelayPlaces},
    relayed::{CircuitLimits, CircuitUpgrade, circuit_yamux},
    transport::TransportWindows,
};
use pigeon_node::relay::{
    circuit_dials::PLACES_OF_A_CIRCUIT, reservations::PLACES_OF_A_RESERVATION,
};

use crate::common::{WAIT, circuit::NoLimits, test_keypair};

const BULK: StreamProtocol = StreamProtocol::new("/pigeon/test-bulk/1");

/// `--max-streams-per-connection`, which gives 13 streams and 4 bulk places.
const STREAMS: usize = 4;

/// How long a network without work is watched.
const QUIET: Duration = Duration::from_millis(500);

#[derive(NetworkBehaviour)]
struct Behaviours {
    relay: relay::Behaviour,
    relay_client: relay::client::Behaviour,
    bulk: BulkBehaviour,
    identify: identify::Behaviour,
}

/// One node of the network, and what its swarm reported.
struct End {
    swarm: Swarm<Behaviours>,
    listens: Vec<Multiaddr>,
    open: Vec<(ConnectionId, PeerId, ConnectedPoint)>,
    direct_ended: usize,
    /// The bulk streams that this end opened, kept open.
    opened: Vec<BulkStream>,
    /// The ones that others opened to it.
    taken: Vec<BulkStream>,
}

impl End {
    fn new() -> Self {
        let windows = TransportWindows::node(STREAMS);
        let limits = CircuitLimits {
            bytes: 1 << 20,
            life: Duration::from_secs(600),
        };
        let relay_limits = relay::Limits {
            reservation_duration: Duration::from_mins(60),
            max_circuit_duration: Duration::from_mins(60),
            max_circuit_bytes: 1 << 20,
        };
        let admission = NoLimits::default();
        let counter = Arc::new(AtomicU64::new(0));
        let config = relay::Config::new(relay_limits, admission, counter).unwrap();
        let swarm = SwarmBuilder::with_existing_identity(test_keypair())
            .with_tokio()
            .with_tcp(tcp::Config::default(), tls::Config::new, move || {
                windows.yamux()
            })
            .unwrap()
            .with_relay_client(
                move |key: &libp2p::identity::Keypair| {
                    CircuitUpgrade::new(key, limits, Arc::default())
                },
                circuit_yamux,
            )
            .unwrap()
            .with_behaviour(|key, relay_client| Behaviours {
                relay: relay::Behaviour::new(key.public().to_peer_id(), config),
                relay_client,
                bulk: BulkBehaviour::new(vec![BULK], BulkLimits::for_node(100, STREAMS).unwrap()),
                identify: identify::Behaviour::new(identify::Config::new(
                    "/pigeon/0".to_owned(),
                    key.public(),
                )),
            })
            .unwrap()
            .with_swarm_config(|config| {
                config.with_idle_connection_timeout(Duration::from_secs(600))
            })
            .build();
        Self {
            swarm,
            listens: Vec::new(),
            open: Vec::new(),
            direct_ended: 0,
            opened: Vec::new(),
            taken: Vec::new(),
        }
    }

    fn id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    fn on_event(&mut self, event: SwarmEvent<BehavioursEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => self.listens.push(address),
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => self.open.push((connection_id, peer_id, endpoint)),
            SwarmEvent::ConnectionClosed {
                connection_id,
                endpoint,
                ..
            } => {
                self.open.retain(|(open, _, _)| *open != connection_id);
                self.direct_ended += usize::from(!endpoint.is_relayed());
            }
            SwarmEvent::Behaviour(BehavioursEvent::Bulk(BulkEvent::Opened(stream))) => {
                self.opened.push(stream);
            }
            SwarmEvent::Behaviour(BehavioursEvent::Bulk(BulkEvent::Inbound(stream))) => {
                self.taken.push(stream);
            }
            _ => {}
        }
    }

    /// The open connections through a relay.
    fn circuits(&self) -> usize {
        self.open
            .iter()
            .filter(|(_, _, point)| point.is_relayed())
            .count()
    }

    /// The direct connection to `peer`.
    fn direct_to(&self, peer: PeerId) -> Option<ConnectionId> {
        self.open
            .iter()
            .find(|(_, open, point)| *open == peer && !point.is_relayed())
            .map(|(connection, _, _)| *connection)
    }

    /// Asks for as many bulk streams to `peer` as a connection could have.
    fn opens_bulk_streams(&mut self, peer: PeerId) {
        let connection = self.direct_to(peer).unwrap();
        for _ in 0..STREAMS {
            self.swarm
                .behaviour_mut()
                .bulk
                .open_stream(peer, connection, BULK);
        }
    }

    fn takes(&self, relay: PeerId, places: usize) -> Option<RelayPlaces> {
        let connection = self.direct_to(relay)?;
        let bulk = &self.swarm.behaviour().bulk;
        bulk.take_for_relay(connection, places)
    }
}

/// Runs all of `ends` until `reached` holds, at most `within`. Returns whether it did.
async fn run<const N: usize>(
    ends: &mut [End; N],
    within: Duration,
    reached: impl Fn(&[End; N]) -> bool,
) -> bool {
    let deadline = Instant::now() + within;
    while !reached(ends) && Instant::now() < deadline {
        let step = poll_fn(|cx| {
            let mut progressed = false;
            for end in ends.iter_mut() {
                while let Poll::Ready(Some(event)) = end.swarm.poll_next_unpin(cx) {
                    end.on_event(event);
                    progressed = true;
                }
            }
            if progressed {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        // A quiet network is looked at again now and then.
        let _ = tokio::time::timeout(Duration::from_millis(50), step).await;
    }
    reached(ends)
}

/// Whether anything that holds a place still opened something: runs a quiet moment.
async fn settle<const N: usize>(ends: &mut [End; N]) {
    run(ends, QUIET, |_| false).await;
}

/// A relay, its guest and another guest, both connected to it.
async fn relay_and_two_guests() -> ([End; 3], Multiaddr) {
    let mut ends = [End::new(), End::new(), End::new()];
    let relay = ends[0].id();
    let listen = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    ends[0].swarm.listen_on(listen).unwrap();
    assert!(run(&mut ends, WAIT, |ends| !ends[0].listens.is_empty()).await);
    let address = ends[0].listens[0].clone().with(Protocol::P2p(relay));
    ends[0].swarm.add_external_address(address.clone());
    for guest in &mut ends[1..] {
        guest.swarm.dial(address.clone()).unwrap();
    }
    let connected = |ends: &[End; 3]| ends[1..].iter().all(|end| end.direct_to(relay).is_some());
    assert!(run(&mut ends, WAIT, connected).await);
    (ends, address)
}

#[tokio::test]
async fn a_connection_full_of_bulk_streams_carries_its_relay_streams_and_lives() {
    let (mut ends, address) = relay_and_two_guests().await;
    let [relay, guest, other] = [&ends[0], &ends[1], &ends[2]].map(End::id);
    let at_the_relay = address.clone().with(Protocol::P2pCircuit);

    // Two reservations, then a circuit each way between the two guests.
    let mut held = Vec::new();
    for end in &mut ends[1..] {
        held.push(end.takes(relay, PLACES_OF_A_RESERVATION).unwrap());
        end.swarm.listen_on(at_the_relay.clone()).unwrap();
    }
    let listening = |ends: &[End; 3]| ends[1..].iter().all(|end| !end.listens.is_empty());
    assert!(run(&mut ends, WAIT, listening).await, "no reservation");
    for (from, to) in [(1, other), (2, guest)] {
        held.push(ends[from].takes(relay, PLACES_OF_A_CIRCUIT).unwrap());
        let options = DialOpts::unknown_peer_id()
            .address(at_the_relay.clone().with(Protocol::P2p(to)))
            .build();
        ends[from].swarm.dial(options).unwrap();
    }
    let met = |ends: &[End; 3]| ends[1..].iter().all(|end| end.circuits() == 2);
    assert!(run(&mut ends, WAIT, met).await, "no circuit");

    // Bulk in both directions, and what a node tells its peers when it changed.
    ends[0].opens_bulk_streams(guest);
    ends[1].opens_bulk_streams(relay);
    for end in &mut ends {
        let peers: Vec<PeerId> = end.swarm.connected_peers().copied().collect();
        end.swarm.behaviour_mut().identify.push(peers);
    }
    settle(&mut ends).await;

    let opened = [ends[0].opened.len(), ends[1].opened.len()];
    assert_eq!(opened, [4, 1], "three of four places are the relay's");
    assert_eq!(ends[1].circuits(), 2, "the circuits live");
    assert!(ends.iter().all(|end| end.direct_ended == 0));

    // The places of the guest come back at once.
    held.clear();
    ends[1].opens_bulk_streams(relay);
    settle(&mut ends).await;
    assert_eq!(ends[1].opened.len(), 4);
}

#[tokio::test]
async fn a_connection_whose_bulk_places_are_taken_has_none_for_a_relay() {
    let (mut ends, _) = relay_and_two_guests().await;
    let relay = ends[0].id();
    ends[1].opens_bulk_streams(relay);
    let full = |ends: &[End; 3]| ends[1].opened.len() == STREAMS;
    assert!(run(&mut ends, WAIT, full).await);
    for places in [PLACES_OF_A_CIRCUIT, PLACES_OF_A_RESERVATION] {
        let taken = ends[1].takes(relay, places);
        assert!(taken.is_none(), "{places} of no free place");
    }
}
