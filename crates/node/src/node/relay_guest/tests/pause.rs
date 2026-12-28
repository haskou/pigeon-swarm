// SPDX-License-Identifier: AGPL-3.0-only
//! When a peer behind a relay is dialed again after its circuit ended: at once when the two
//! nodes met, and after ten minutes when they did not.

use super::*;

/// A node whose operator listed one peer behind a relay, and the end of its connections.
struct Listed {
    node: Node,
    peer: PeerId,
}

impl Listed {
    fn new() -> Self {
        let (relay, peer) = (PeerId::random(), PeerId::random());
        Self {
            node: node(&["--peer", &behind(relay, peer)]),
            peer,
        }
    }

    /// The circuit that is due at `now`, with its place. No other connection of the peer
    /// counts here.
    fn circuit(&mut self, now: Instant) -> Option<ConnectionId> {
        let relay = ConnectionId::new_unchecked(1);
        let _handler = places_on(&mut self.node, relay);
        let bulk = &self.node.swarm.behaviour().inner().bulk;
        let due = self.node.guest.circuits.due(
            now,
            |_| false,
            |_| Way::Place(bulk.take_for_relay(relay, 1).unwrap()),
        );
        due.iter().find_map(|dial| match dial {
            CircuitDial::Circuit(dial) => Some(dial.connection()),
            CircuitDial::Relay(_) => None,
        })
    }

    /// A direct connection to the peer is open, of this `class`.
    fn meets(&mut self, class: ConnectionClass) {
        let direct = dialed(&mut self.node, self.peer);
        self.node.swarm.behaviour_mut().set_class(direct, class);
    }

    fn dial_fails(&mut self, connection_id: ConnectionId) {
        let failed = SwarmEvent::OutgoingConnectionError {
            connection_id,
            peer_id: Some(self.peer),
            error: DialError::Aborted,
        };
        tell(&mut self.node, failed);
    }

    fn punch_ends(&mut self, peer: PeerId, direct: bool) {
        let ended = BehaviourEvent::Punch(PunchEnded { peer, direct });
        tell(
            &mut self.node,
            SwarmEvent::Behaviour(GateEvent::Inner(ended)),
        );
    }
}

/// Anybody can open a connection and prove nothing on it.
#[tokio::test]
async fn a_circuit_leads_to_a_pause_unless_the_peer_proved_itself_on_a_direct_connection() {
    let cases = [
        (None, false),
        (Some(ConnectionClass::Undecided), false),
        (Some(ConnectionClass::Client), false),
        (Some(ConnectionClass::Node), true),
    ];
    for (class, again) in cases {
        for fails in [false, true] {
            let mut listed = Listed::new();
            let now = Instant::now();
            let circuit = listed.circuit(now).expect("the first one is due");
            if let Some(class) = class {
                listed.meets(class);
            }
            if fails {
                listed.dial_fails(circuit);
            } else {
                closes(&mut listed.node, circuit, listed.peer);
            }

            // The stream of a failed dial holds the way for a minute.
            let later = listed.circuit(now + 65 * SECOND);
            assert_eq!(later.is_some(), again, "{class:?}, failed: {fails}");
        }
    }
}

/// The proof on the direct connection can verify after the relayed one is gone.
#[tokio::test]
async fn a_punch_that_ends_with_a_direct_connection_ends_the_pause_of_that_peer_only() {
    let mut listed = Listed::new();
    let now = Instant::now();
    let circuit = listed.circuit(now).expect("the first one is due");
    closes(&mut listed.node, circuit, listed.peer);
    let peer = listed.peer;

    listed.punch_ends(peer, false);
    assert_eq!(listed.circuit(now), None, "without a direct connection");
    listed.punch_ends(PeerId::random(), true);
    assert_eq!(listed.circuit(now), None, "another peer");
    listed.punch_ends(peer, true);
    assert!(listed.circuit(now).is_some());
}
