// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the addresses at which a relay answers.

use super::*;

const LOOPBACK: &str = "/ip4/127.0.0.1/tcp/4001";
const INTERNAL: &str = "/ip4/10.0.0.7/tcp/4001";
const PUBLIC: &str = "/ip4/203.0.114.7/tcp/4001";

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

/// Of the three addresses, those at which a relay under `policy` answers.
fn answered(policy: DialPolicy) -> Vec<&'static str> {
    let mut addresses = RelayAddresses::new(policy, &[]);
    [LOOPBACK, INTERNAL, PUBLIC]
        .into_iter()
        .filter(|text| addresses.add(&address(text)))
        .collect()
}

#[test]
fn a_relay_answers_at_the_listen_addresses_that_others_can_dial() {
    assert_eq!(answered(DialPolicy::Public), [PUBLIC]);
    assert_eq!(answered(DialPolicy::PublicPlusInternal), [INTERNAL, PUBLIC]);
}

#[test]
fn a_relay_that_nobody_can_reach_is_told_once() {
    let mut addresses = RelayAddresses::new(DialPolicy::Public, &[]);
    assert!(
        !addresses.stays_off_unsaid(),
        "the node does not listen yet"
    );

    addresses.add(&address(LOOPBACK));
    assert!(addresses.stays_off_unsaid());

    assert!(!addresses.stays_off_unsaid());
    addresses.add(&address(INTERNAL));
    assert!(!addresses.stays_off_unsaid(), "it was said before");
}

#[test]
fn a_relay_is_told_to_be_off_only_when_its_last_good_address_is_gone() {
    let mut addresses = RelayAddresses::new(DialPolicy::Public, &[]);
    addresses.add(&address(LOOPBACK));
    addresses.add(&address(PUBLIC));
    assert!(!addresses.stays_off_unsaid());

    addresses.remove(&address(PUBLIC));

    assert!(addresses.stays_off_unsaid());
}

/// The operator knows the address better than the node, which may stand behind a router.
#[test]
fn a_relay_with_named_addresses_answers_at_no_listen_address_and_never_stays_off() {
    let named = ["/ip4/203.0.114.9/tcp/4001".parse().unwrap()];
    let mut addresses = RelayAddresses::new(DialPolicy::Public, &named);

    let answers = ["/ip4/203.0.114.7/tcp/4001", "/ip4/10.0.0.7/tcp/4001"]
        .map(|address| addresses.add(&address.parse().unwrap()));

    assert_eq!(answers, [false, false]);
    addresses.remove(&"/ip4/203.0.114.7/tcp/4001".parse().unwrap());
    assert!(!addresses.stays_off_unsaid());
}
