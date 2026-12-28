// SPDX-License-Identifier: AGPL-3.0-only
//! Where `/libp2p/dcutr` may run (networks design section 4.3.5): on a proven connection
//! through a relay, opened by the node that was asked and taken by the one that asked. Every
//! other state and direction refuses it.

use super::*;

const PUNCH: &str = "/libp2p/dcutr";

/// What a state offers, does with an inbound stream and does with an outbound one.
type Judged = (bool, Inbound, Outbound);

fn judged(state: ClassState) -> Judged {
    let kind = stream_kind(PUNCH);
    let mut taken = state;
    (
        state.listens_for(kind),
        taken.on_inbound(kind),
        state.on_outbound(kind),
    )
}

/// The states of a connection from its start to the end of its proof.
struct States {
    undecided: ClassState,
    pending: ClassState,
    node: ClassState,
    closed: ClassState,
}

fn states(inbound: bool, role: ProofRole, path: ConnectionPath) -> States {
    let undecided = ClassState::new(inbound, role, path);
    let mut pending = undecided;
    pending.on_proof_opened();
    pending.on_inbound(StreamKind::Proof);
    let (mut node, mut closed) = (pending, pending);
    node.on_proof(true);
    closed.on_proof(false);
    States {
        undecided,
        pending,
        node,
        closed,
    }
}

#[test]
fn the_protocol_of_the_hole_punch_has_a_kind_of_its_own() {
    assert_eq!(stream_kind(PUNCH), StreamKind::HolePunch);
    for other in [
        "/libp2p/dcutr/1",
        "/libp2p/dcut",
        "/libp2p/circuit/relay/0.2.0/hop",
    ] {
        assert_eq!(stream_kind(other), StreamKind::Other, "{other}");
    }
}

#[test]
fn the_node_that_was_asked_opens_the_exchange_after_the_proof_and_never_takes_one() {
    let asked = states(true, ProofRole::Answers, ConnectionPath::Relayed);
    let closes = (false, Inbound::Close, Outbound::Hold);
    assert_eq!(judged(asked.undecided), closes);
    let waits = (false, Inbound::Refuse, Outbound::Hold);
    assert_eq!(judged(asked.pending), waits);
    let opens = (false, Inbound::Refuse, Outbound::Open);
    assert_eq!(judged(asked.node), opens);
    let over = (false, Inbound::Refuse, Outbound::Drop);
    assert_eq!(judged(asked.closed), over);
}

/// The other end verified this node first and may open the exchange before its own proof is
/// read here, so that stream waits.
#[test]
fn the_node_that_asked_takes_the_exchange_after_the_proof_and_never_opens_one() {
    let asks = states(false, ProofRole::Opens, ConnectionPath::Relayed);
    let closes = (false, Inbound::Close, Outbound::Hold);
    assert_eq!(judged(asks.undecided), closes);
    let waits = (true, Inbound::Hold, Outbound::Hold);
    assert_eq!(judged(asks.pending), waits);
    let takes = (true, Inbound::Forward, Outbound::Drop);
    assert_eq!(judged(asks.node), takes);
    let over = (false, Inbound::Refuse, Outbound::Drop);
    assert_eq!(judged(asks.closed), over);
}

#[test]
fn a_direct_connection_never_carries_a_hole_punch() {
    for (inbound, role) in [
        (true, ProofRole::Answers),
        (false, ProofRole::Answers),
        (false, ProofRole::Opens),
    ] {
        let direct = states(inbound, role, ConnectionPath::Direct);
        for state in [direct.undecided, direct.pending, direct.node, direct.closed] {
            let (offers, taken, opened) = judged(state);
            assert!(!offers, "{state:?}");
            assert!(
                matches!(taken, Inbound::Refuse | Inbound::Close),
                "{taken:?} {state:?}"
            );
            assert_ne!(opened, Outbound::Open, "{state:?}");
        }
    }
    let mut client = ClassState::new(true, ProofRole::Answers, ConnectionPath::Direct);
    client.on_inbound(StreamKind::Client);
    let refused = (false, Inbound::Refuse, Outbound::Drop);
    assert_eq!(judged(client), refused, "the connection of a client");
}
