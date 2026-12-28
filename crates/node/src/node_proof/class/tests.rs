// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the class of a connection (ADR 0034 section 2.4 and the table of
//! `class.rs`): the role comes from the handshake role, a stream negotiated
//! under an earlier class is judged again, and no outbound stream opens before
//! the node class or on a client class.

use libp2p::core::Endpoint;

use super::*;

mod punch;
mod relayed;

/// The ids of ADR 0018 section 3.3 and ADR 0036 section 2.2, written out: a
/// test does not take them from the code under test.
const CLIENT_PROTOCOLS: [&str; 4] = [
    "/pigeon/mailbox/1",
    "/pigeon/directory/0",
    "/pigeon/mailbox-notify/1",
    "/pigeon/intro-notify/1",
];

const IDENTIFY_PROTOCOLS: [&str; 2] = ["/ipfs/id/1.0.0", "/ipfs/id/push/1.0.0"];

const NODE_PROTOCOLS: [&str; 4] = [
    "/libp2p/circuit/relay/0.2.0/hop",
    "/libp2p/circuit/relay/0.2.0/stop",
    "/ipfs/kad/1.0.0",
    "/pigeon/not-a-protocol/1",
];

fn inbound() -> ClassState {
    ClassState::new(true, ProofRole::Answers, ConnectionPath::Direct)
}

fn outbound_opener() -> ClassState {
    ClassState::new(false, ProofRole::Opens, ConnectionPath::Direct)
}

fn outbound_answerer() -> ClassState {
    ClassState::new(false, ProofRole::Answers, ConnectionPath::Direct)
}

fn verified(mut state: ClassState) -> ClassState {
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Forward);
    state.on_proof(true);
    state
}

#[test]
fn the_proof_role_follows_the_security_role_after_any_override() {
    assert_eq!(proof_role(Endpoint::Dialer), ProofRole::Opens);
    assert_eq!(proof_role(Endpoint::Listener), ProofRole::Answers);
}

#[test]
fn each_protocol_has_its_kind() {
    assert_eq!(stream_kind("/pigeon/node-proof/1"), StreamKind::Proof);
    for client in CLIENT_PROTOCOLS {
        assert_eq!(stream_kind(client), StreamKind::Client, "{client}");
    }
    for identify in IDENTIFY_PROTOCOLS {
        assert_eq!(stream_kind(identify), StreamKind::Identify, "{identify}");
    }
    for other in NODE_PROTOCOLS {
        assert_eq!(stream_kind(other), StreamKind::Other, "{other}");
    }
    // A prefix or a suffix of a client protocol is not one.
    assert_eq!(stream_kind("/pigeon/mailbox/10"), StreamKind::Other);
    assert_eq!(stream_kind("/pigeon/mailbox/"), StreamKind::Other);
    assert_eq!(stream_kind("/ipfs/id/push/1.0.00"), StreamKind::Other);
}

#[test]
fn a_new_connection_is_undecided_and_an_inbound_one_listens_for_proof_and_client_only() {
    let state = inbound();
    assert_eq!(state.class(), ConnectionClass::Undecided);
    assert!(state.listens_for(StreamKind::Proof));
    assert!(state.listens_for(StreamKind::Client));
    assert!(!state.listens_for(StreamKind::Other));
}

#[test]
fn an_outbound_opener_listens_for_nothing_and_an_outbound_answerer_for_the_proof_only() {
    let opener = outbound_opener();
    assert!(!opener.listens_for(StreamKind::Proof));
    assert!(!opener.listens_for(StreamKind::Client));
    assert!(!opener.listens_for(StreamKind::Other));
    let answerer = outbound_answerer();
    assert!(answerer.listens_for(StreamKind::Proof));
    assert!(!answerer.listens_for(StreamKind::Client));
    assert!(!answerer.listens_for(StreamKind::Other));
}

#[test]
fn an_inbound_first_client_stream_makes_the_client_class() {
    let mut state = inbound();
    assert_eq!(state.on_inbound(StreamKind::Client), Inbound::Forward);
    assert_eq!(state.class(), ConnectionClass::Client);
}

#[test]
fn a_client_class_connection_takes_only_client_streams_and_is_never_asked_for_a_proof() {
    let mut state = inbound();
    state.on_inbound(StreamKind::Client);
    assert!(state.listens_for(StreamKind::Client));
    assert!(!state.listens_for(StreamKind::Proof));
    assert!(!state.listens_for(StreamKind::Other));
    assert_eq!(state.on_inbound(StreamKind::Client), Inbound::Forward);
    assert_eq!(state.on_inbound(StreamKind::Other), Inbound::Refuse);
    // A proof stream after the client class cannot turn it into a node class.
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Refuse);
    assert_eq!(state.class(), ConnectionClass::Client);
}

#[test]
fn the_node_opens_no_stream_on_a_client_class_connection() {
    let mut state = inbound();
    state.on_inbound(StreamKind::Client);
    assert_eq!(state.on_outbound(StreamKind::Other), Outbound::Drop);
}

#[test]
fn an_outbound_stream_waits_until_the_class_is_decided() {
    assert_eq!(inbound().on_outbound(StreamKind::Other), Outbound::Hold);
    assert_eq!(
        outbound_opener().on_outbound(StreamKind::Other),
        Outbound::Hold
    );
    let mut pending = inbound();
    pending.on_inbound(StreamKind::Proof);
    assert_eq!(pending.class(), ConnectionClass::NodePending);
    assert_eq!(pending.on_outbound(StreamKind::Other), Outbound::Hold);
    assert_eq!(
        verified(inbound()).on_outbound(StreamKind::Other),
        Outbound::Open
    );
}

#[test]
fn a_verified_proof_makes_the_node_class_and_opens_every_protocol_but_a_second_proof() {
    let mut state = verified(inbound());
    assert_eq!(state.class(), ConnectionClass::Node);
    assert!(state.listens_for(StreamKind::Client));
    assert!(state.listens_for(StreamKind::Other));
    assert!(!state.listens_for(StreamKind::Proof));
    assert_eq!(state.on_inbound(StreamKind::Other), Inbound::Forward);
    assert_eq!(state.on_inbound(StreamKind::Client), Inbound::Forward);
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Refuse);
}

#[test]
fn a_refused_proof_closes_the_connection() {
    let mut state = inbound();
    state.on_inbound(StreamKind::Proof);
    state.on_proof(false);
    assert_eq!(state.class(), ConnectionClass::Closed);
    assert_eq!(state.on_outbound(StreamKind::Other), Outbound::Drop);
    assert!(!state.listens_for(StreamKind::Client));
}

#[test]
fn while_the_proof_is_pending_every_other_stream_is_refused() {
    // Two streams negotiated at once: the proof finished first, the client
    // stream after it. The class is the proof's; the client stream is refused.
    let mut state = inbound();
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Forward);
    assert!(!state.listens_for(StreamKind::Client));
    assert!(!state.listens_for(StreamKind::Other));
    assert_eq!(state.on_inbound(StreamKind::Client), Inbound::Refuse);
    assert_eq!(state.on_inbound(StreamKind::Other), Inbound::Refuse);
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Refuse);
    assert_eq!(state.class(), ConnectionClass::NodePending);
}

#[test]
fn a_proof_stream_negotiated_after_the_client_class_is_refused() {
    // The mirror race: the client stream finished first.
    let mut state = inbound();
    state.on_inbound(StreamKind::Client);
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Refuse);
    assert_eq!(state.class(), ConnectionClass::Client);
}

/// A connection in each state that a proof role can bring it to.
fn every_state_of(path: ConnectionPath) -> Vec<ClassState> {
    let mut states = Vec::new();
    for (inbound, role) in [
        (true, ProofRole::Answers),
        (false, ProofRole::Answers),
        (false, ProofRole::Opens),
    ] {
        let new = ClassState::new(inbound, role, path);
        let mut pending = new;
        pending.on_proof_opened();
        pending.on_inbound(StreamKind::Proof);
        let mut node = pending;
        node.on_proof(true);
        let mut refused = pending;
        refused.on_proof(false);
        states.extend([new, pending, node, refused]);
    }
    states
}

#[test]
fn a_relayed_connection_never_offers_nor_takes_the_protocol_that_asks_a_relay() {
    let hop = stream_kind("/libp2p/circuit/relay/0.2.0/hop");
    let taken = |state: &ClassState| {
        let mut judged = *state;
        state.listens_for(hop) || matches!(judged.on_inbound(hop), Inbound::Forward | Inbound::Hold)
    };

    let relayed = every_state_of(ConnectionPath::Relayed);
    let direct = every_state_of(ConnectionPath::Direct);

    for state in &relayed {
        assert!(!taken(state), "{state:?}");
    }
    assert!(
        direct.iter().any(taken),
        "a direct node connection takes it"
    );
}

#[test]
fn a_first_stream_of_another_protocol_closes_an_undecided_inbound_connection() {
    let mut state = inbound();
    assert_eq!(state.on_inbound(StreamKind::Other), Inbound::Close);
    assert_eq!(state.class(), ConnectionClass::Closed);
}

#[test]
fn an_outbound_connection_never_becomes_client_class() {
    for mut state in [outbound_opener(), outbound_answerer()] {
        assert_eq!(state.on_inbound(StreamKind::Client), Inbound::Close);
        assert_eq!(state.class(), ConnectionClass::Closed);
    }
}

#[test]
fn an_outbound_opener_refuses_a_proof_stream_from_the_other_side() {
    let mut state = outbound_opener();
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Close);
}

#[test]
fn an_outbound_answerer_takes_the_dialers_proof() {
    let state = verified(outbound_answerer());
    assert_eq!(state.class(), ConnectionClass::Node);
}

#[test]
fn the_deadline_closes_an_undecided_or_pending_connection_only() {
    let mut undecided = inbound();
    assert!(undecided.on_deadline());
    assert_eq!(undecided.class(), ConnectionClass::Closed);
    let mut pending = inbound();
    pending.on_inbound(StreamKind::Proof);
    assert!(pending.on_deadline());
    let mut node = verified(inbound());
    assert!(!node.on_deadline());
    assert_eq!(node.class(), ConnectionClass::Node);
    let mut client = inbound();
    client.on_inbound(StreamKind::Client);
    assert!(!client.on_deadline());
    assert_eq!(client.class(), ConnectionClass::Client);
}

#[test]
fn an_outbound_opener_reaches_the_node_class_through_its_own_exchange() {
    let mut state = outbound_opener();
    state.on_proof_opened();
    assert_eq!(state.class(), ConnectionClass::NodePending);
    assert_eq!(state.on_outbound(StreamKind::Other), Outbound::Hold);
    state.on_proof(true);
    assert_eq!(state.class(), ConnectionClass::Node);
    assert_eq!(state.on_outbound(StreamKind::Other), Outbound::Open);
}

#[test]
fn an_outbound_opener_whose_answer_is_refused_is_closed() {
    let mut state = outbound_opener();
    state.on_proof_opened();
    state.on_proof(false);
    assert_eq!(state.class(), ConnectionClass::Closed);
}

fn pending_opener() -> ClassState {
    let mut state = outbound_opener();
    state.on_proof_opened();
    state
}

#[test]
fn a_pending_opener_offers_client_and_node_protocols_and_holds_what_they_negotiate() {
    // The listener verified this node first and may open its streams before its
    // answer is read: they are taken, not refused, and wait for the verdict.
    let mut state = pending_opener();
    assert_eq!(state.class(), ConnectionClass::NodePending);
    assert!(state.listens_for(StreamKind::Client));
    assert!(state.listens_for(StreamKind::Other));
    assert!(!state.listens_for(StreamKind::Proof));
    assert_eq!(state.on_inbound(StreamKind::Client), Inbound::Hold);
    assert_eq!(state.on_inbound(StreamKind::Other), Inbound::Hold);
    assert_eq!(state.on_inbound(StreamKind::Proof), Inbound::Refuse);
    assert_eq!(state.class(), ConnectionClass::NodePending);
}

#[test]
fn a_pending_answerer_still_offers_and_holds_nothing() {
    let mut state = inbound();
    state.on_inbound(StreamKind::Proof);
    for kind in [StreamKind::Proof, StreamKind::Client, StreamKind::Other] {
        assert!(!state.listens_for(kind), "{kind:?}");
        assert_ne!(state.on_inbound(kind), Inbound::Hold, "{kind:?}");
    }
}

#[test]
fn a_held_stream_is_forwarded_after_the_verdict_only_on_the_node_class() {
    let mut node = pending_opener();
    node.on_proof(true);
    assert_eq!(node.on_inbound(StreamKind::Other), Inbound::Forward);
    let mut closed = pending_opener();
    closed.on_proof(false);
    assert_eq!(closed.on_inbound(StreamKind::Other), Inbound::Refuse);
    assert!(!closed.listens_for(StreamKind::Other));
}

#[test]
fn the_deadline_closes_a_pending_opener() {
    let mut state = pending_opener();
    assert!(state.on_deadline());
    assert_eq!(state.class(), ConnectionClass::Closed);
}

#[test]
fn only_a_node_class_connection_holds_node_privileges() {
    assert!(ConnectionClass::holds_node_privileges(Some(
        ConnectionClass::Node
    )));
    for class in [
        ConnectionClass::Undecided,
        ConnectionClass::NodePending,
        ConnectionClass::Client,
        ConnectionClass::Closed,
    ] {
        assert!(
            !ConnectionClass::holds_node_privileges(Some(class)),
            "{class:?}"
        );
    }
    assert!(!ConnectionClass::holds_node_privileges(None));
}

#[test]
fn a_proof_opened_by_an_answerer_or_after_the_class_is_decided_changes_nothing() {
    let mut answerer = inbound();
    answerer.on_proof_opened();
    assert_eq!(answerer.class(), ConnectionClass::Undecided);
    let mut node = verified(inbound());
    node.on_proof_opened();
    assert_eq!(node.class(), ConnectionClass::Node);
}
