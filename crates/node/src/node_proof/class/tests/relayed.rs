// SPDX-License-Identifier: AGPL-3.0-only
//! The class table of a connection through a relay beside the one of a direct connection
//! (networks design section 4.3.5): every state, every kind of stream, both directions.

use super::*;

const KINDS: [StreamKind; 4] = [
    StreamKind::Proof,
    StreamKind::Client,
    StreamKind::Identify,
    StreamKind::Other,
];

/// Where Identify and the other protocols stand in [`KINDS`].
const IDENTIFY: usize = 2;
const OTHER: usize = 3;

/// The three ways to be one end of a connection: whether the peer dialed, and the role.
const ENDS: [(bool, ProofRole); 3] = [
    (true, ProofRole::Answers),
    // The hole-punch dial: this node dialed, in the listener role.
    (false, ProofRole::Answers),
    (false, ProofRole::Opens),
];

/// What a state offers, does with an inbound stream and does with an outbound one, for each
/// of [`KINDS`].
type Row = ([bool; 4], [Inbound; 4], [Outbound; 4]);

fn row(state: ClassState) -> Row {
    (
        KINDS.map(|kind| state.listens_for(kind)),
        KINDS.map(|kind| {
            let mut judged = state;
            judged.on_inbound(kind)
        }),
        KINDS.map(|kind| state.on_outbound(kind)),
    )
}

fn undecided((inbound, role): (bool, ProofRole), path: ConnectionPath) -> ClassState {
    ClassState::new(inbound, role, path)
}

fn pending(end: (bool, ProofRole), path: ConnectionPath) -> ClassState {
    let mut state = undecided(end, path);
    state.on_proof_opened();
    state.on_inbound(StreamKind::Proof);
    assert_eq!(state.class(), ConnectionClass::NodePending);
    state
}

fn decided(end: (bool, ProofRole), path: ConnectionPath, verified: bool) -> ClassState {
    let mut state = pending(end, path);
    state.on_proof(verified);
    state
}

const YES: bool = true;
const NO: bool = false;
const HELD: [Outbound; 4] = [Outbound::Hold; 4];
const DROPPED: [Outbound; 4] = [Outbound::Drop; 4];
const REFUSED: [Inbound; 4] = [Inbound::Refuse; 4];
const CLOSES: [Inbound; 4] = [Inbound::Close; 4];

#[test]
fn a_relayed_connection_that_proved_nothing_offers_the_proof_and_closes_at_any_other_stream() {
    let [came_in, punched, dialed] = ENDS;
    for end in [came_in, punched] {
        let expected = (
            [YES, NO, NO, NO],
            [
                Inbound::Forward,
                Inbound::Close,
                Inbound::Close,
                Inbound::Close,
            ],
            HELD,
        );
        assert_eq!(
            row(undecided(end, ConnectionPath::Relayed)),
            expected,
            "{end:?}"
        );
    }
    let expected = ([NO; 4], CLOSES, HELD);
    assert_eq!(row(undecided(dialed, ConnectionPath::Relayed)), expected);
}

#[test]
fn a_client_protocol_never_makes_a_relayed_connection_one_of_a_client() {
    for end in ENDS {
        let mut state = undecided(end, ConnectionPath::Relayed);
        assert_eq!(state.on_inbound(StreamKind::Client), Inbound::Close);
        assert_eq!(state.class(), ConnectionClass::Closed, "{end:?}");
    }
}

#[test]
fn while_the_proof_runs_a_relayed_connection_holds_identify_and_nothing_else() {
    let [came_in, punched, dialed] = ENDS;
    for end in [came_in, punched] {
        let expected = ([NO; 4], REFUSED, HELD);
        assert_eq!(
            row(pending(end, ConnectionPath::Relayed)),
            expected,
            "{end:?}"
        );
    }
    let expected = (
        [NO, NO, YES, NO],
        [
            Inbound::Refuse,
            Inbound::Refuse,
            Inbound::Hold,
            Inbound::Refuse,
        ],
        HELD,
    );
    assert_eq!(row(pending(dialed, ConnectionPath::Relayed)), expected);
}

#[test]
fn a_proven_relayed_connection_carries_identify_both_ways_and_nothing_else() {
    for end in ENDS {
        let state = decided(end, ConnectionPath::Relayed, true);
        assert_eq!(state.class(), ConnectionClass::Node);
        let expected = (
            [NO, NO, YES, NO],
            [
                Inbound::Refuse,
                Inbound::Refuse,
                Inbound::Forward,
                Inbound::Refuse,
            ],
            [
                Outbound::Drop,
                Outbound::Drop,
                Outbound::Open,
                Outbound::Drop,
            ],
        );
        assert_eq!(row(state), expected, "{end:?}");
    }
}

#[test]
fn a_relayed_connection_with_a_refused_proof_or_past_its_deadline_carries_nothing() {
    for end in ENDS {
        let refused = decided(end, ConnectionPath::Relayed, false);
        let mut late = undecided(end, ConnectionPath::Relayed);
        assert!(late.on_deadline());
        for state in [refused, late] {
            assert_eq!(state.class(), ConnectionClass::Closed);
            assert_eq!(row(state), ([NO; 4], REFUSED, DROPPED), "{end:?}");
        }
    }
}

/// Identify has a kind of its own only for the relayed connection.
#[test]
fn a_direct_connection_treats_identify_as_any_other_stream_of_a_node() {
    for end in ENDS {
        for state in [
            undecided(end, ConnectionPath::Direct),
            pending(end, ConnectionPath::Direct),
            decided(end, ConnectionPath::Direct, true),
            decided(end, ConnectionPath::Direct, false),
        ] {
            let (offers, inbound, outbound) = row(state);
            assert_eq!(offers[IDENTIFY], offers[OTHER], "{state:?}");
            assert_eq!(inbound[IDENTIFY], inbound[OTHER], "{state:?}");
            assert_eq!(outbound[IDENTIFY], outbound[OTHER], "{state:?}");
        }
    }
    let node = decided(ENDS[0], ConnectionPath::Direct, true);
    let everything_but_a_second_proof = (
        [NO, YES, YES, YES],
        [
            Inbound::Refuse,
            Inbound::Forward,
            Inbound::Forward,
            Inbound::Forward,
        ],
    );
    let (offers, inbound, outbound) = row(node);
    assert_eq!((offers, inbound), everything_but_a_second_proof);
    assert_eq!(outbound[1..], [Outbound::Open; 3]);
}
