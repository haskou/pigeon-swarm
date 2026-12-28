// SPDX-License-Identifier: AGPL-3.0-only
//! One dial after the other, three in all, and what ends them.

use libp2p::{multiaddr::Protocol, swarm::ConnectionDenied};

use super::*;
use crate::peer_cache::test_builders::{new_peer, tcp_address};

/// A relayed connection whose peer asked this node.
fn circuit() -> Circuit {
    Circuit::new(new_peer(), true, true, dcutr::Behaviour::new(new_peer()))
}

fn dial(circuit: &Circuit) -> DialOpts {
    DialOpts::peer_id(circuit.peer).build()
}

/// Asks for a dial and starts what may start.
fn dials(circuit: &mut Circuit) -> Option<ConnectionId> {
    circuit.wants(dial(circuit));
    circuit.next_dial().map(|dial| dial.connection_id())
}

/// The exchange for the next try can end a little before the dial of the last one.
#[test]
fn a_dial_waits_for_the_end_of_the_one_before() {
    let mut circuit = circuit();
    assert!(!circuit.waits());
    let first = dials(&mut circuit).expect("nothing runs");
    assert!(circuit.waits());
    assert!(circuit.owns(first));

    assert_eq!(dials(&mut circuit), None, "one runs");
    assert!(circuit.owns(first));

    circuit.settled();
    assert!(!circuit.owns(first));
    let second = circuit.next_dial().expect("it waited");
    assert!(circuit.owns(second.connection_id()));
    circuit.settled();
    assert!(circuit.next_dial().is_none(), "it started once");
}

#[test]
fn after_the_end_no_dial_starts_neither_a_waiting_one_nor_a_new_one() {
    let mut circuit = circuit();
    dials(&mut circuit).expect("nothing runs");
    circuit.wants(dial(&circuit));
    circuit.end();
    circuit.settled();
    assert!(circuit.next_dial().is_none(), "the waiting one");
    assert_eq!(dials(&mut circuit), None, "a new one");
}

#[test]
fn another_try_follows_two_dials_that_failed_and_not_the_third() {
    let mut circuit = circuit();
    for more in [true, true, false] {
        dials(&mut circuit).expect("nothing runs");
        circuit.settled();
        assert_eq!(circuit.may_try_again(&DialError::Aborted), more);
    }
}

#[test]
fn no_try_follows_a_dial_that_this_node_refused_or_the_end() {
    let mut refused = circuit();
    dials(&mut refused).expect("nothing runs");
    let cause = ConnectionDenied::new(AddressRefusal::None);
    assert!(!refused.may_try_again(&DialError::Denied { cause }));

    let mut over = circuit();
    dials(&mut over).expect("nothing runs");
    over.end();
    assert!(!over.may_try_again(&DialError::Aborted));
}

#[test]
fn a_later_try_names_some_addresses_of_the_first_one_and_no_other() {
    let mut circuit = circuit();
    let [one, two, three] = [1, 2, 3].map(|last| tcp_address([198, 51, 99, last]));
    let mut check = |named: &[Multiaddr]| circuit.check(named, DialPolicy::Public, &[]);

    assert_eq!(check(&[]), Err(AddressRefusal::None), "no first try yet");
    assert_eq!(check(&[one.clone(), two.clone()]), Ok(()));
    assert_eq!(check(&[two]), Ok(()), "fewer");
    let refused = Err(AddressRefusal::NotOfTheFirstTry);
    assert_eq!(check(&[one.clone(), three]), refused);
    assert_eq!(check(&[one]), Ok(()), "the second try took nothing away");
}

#[test]
fn an_address_names_the_peer_of_the_relayed_connection_or_nobody() {
    let mut circuit = circuit();
    let peer = circuit.peer;
    let address = tcp_address([198, 51, 99, 1]);
    let mut check = |peer| {
        let named = [address.clone().with(Protocol::P2p(peer))];
        circuit.check(&named, DialPolicy::Public, &[])
    };
    assert_eq!(check(new_peer()), Err(AddressRefusal::Form));
    assert_eq!(check(peer), Ok(()));
}
