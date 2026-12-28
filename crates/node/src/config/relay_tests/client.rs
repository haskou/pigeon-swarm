// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the options of a node that others may not reach: `--public-address` and
//! `--relays`.

use libp2p::{Multiaddr, PeerId};

use super::*;
use crate::config::{RelayClient, RelayClientError};

const TCP: &str = "/ip4/203.0.114.7/tcp/4001";

fn with(options: &[&str]) -> Config {
    parse(options)
}

fn client(options: &[&str]) -> Result<RelayClient, RelayClientError> {
    with(options).relay_client()
}

/// The first line that the node prints when it does not start.
fn refusal(options: &[&str]) -> String {
    with(options).validate().err().unwrap_or_default()
}

#[test]
fn a_node_asks_three_relays_and_names_no_address_by_default() {
    assert_eq!(
        client(&[]),
        Ok(RelayClient {
            public_addresses: Vec::new(),
            relays: 3
        })
    );
}

#[test]
fn a_node_may_want_none_to_eight_relays() {
    for (value, expected) in [("0", 0), ("8", 8)] {
        let relays = client(&["--relays", value]).map(|client| client.relays);
        assert_eq!(relays, Ok(expected));
        assert_eq!(refusal(&["--relays", value]), "");
    }

    assert_eq!(client(&["--relays", "9"]), Err(RelayClientError::Relays));
    assert_eq!(refusal(&["--relays", "9"]), "--relays must be 0 to 8");
}

#[test]
fn a_public_address_has_one_of_four_shapes() {
    let shapes = [
        TCP,
        "/ip4/203.0.114.7/udp/4001/quic-v1",
        "/ip6/2a01:db8::7/tcp/4001",
        "/ip6/2a01:db8::7/udp/4001/quic-v1",
    ];
    for shape in shapes {
        let address: Multiaddr = shape.parse().unwrap();
        let named = client(&["--public-address", shape]).map(|client| client.public_addresses);
        assert_eq!(named, Ok(vec![address]));
        assert_eq!(refusal(&["--public-address", shape]), "");
    }
}

#[test]
fn an_address_of_another_shape_or_that_nobody_could_reach_stops_the_start() {
    let named = format!("{TCP}/p2p/{}", PeerId::random());
    let relayed = format!("{named}/p2p-circuit");
    for text in [
        named.as_str(),
        relayed.as_str(),
        "/dns4/node.example/tcp/4001",
        "/ip4/203.0.114.7",
        "/ip4/203.0.114.7/udp/4001",
        "/ip4/203.0.114.7/tcp/4001/ws",
        "/ip4/203.0.114.7/tcp/0",
        "/ip4/0.0.0.0/tcp/4001",
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/10.0.0.7/tcp/4001",
        "/ip6/fe80::7/tcp/4001",
    ] {
        let address: Multiaddr = text.parse().unwrap();
        let options = ["--public-address", text];
        assert_eq!(client(&options), Err(RelayClientError::Address(address)));
        assert_eq!(
            refusal(&options),
            format!(
                "--public-address {text} must be a public address like /ip4/<ip>/tcp/<port> or \
                 /ip4/<ip>/udp/<port>/quic-v1, with nothing behind it"
            )
        );
    }
}

/// The nodes of a test network reach each other at private addresses.
#[test]
fn a_node_that_dials_internal_addresses_may_name_one() {
    let options = |address| ["--allow-internal-addresses", "--public-address", address];
    let internal = "/ip4/10.0.0.7/tcp/4001";
    let named = client(&options(internal)).map(|client| client.public_addresses);
    assert_eq!(named, Ok(vec![internal.parse().unwrap()]));

    assert!(client(&options("/ip4/127.0.0.1/tcp/4001")).is_err());
}

#[test]
fn a_node_names_at_most_eight_addresses() {
    let list = |count: u8| {
        let addresses: Vec<String> = (1..=count)
            .map(|host| format!("/ip4/203.0.114.{host}/tcp/4001"))
            .collect();
        addresses.join(",")
    };
    let count = |list: &str| {
        client(&["--public-address", list]).map(|client| client.public_addresses.len())
    };
    assert_eq!(count(&list(8)), Ok(8));

    assert_eq!(count(&list(9)), Err(RelayClientError::TooManyAddresses));
    assert_eq!(
        refusal(&["--public-address", &list(9)]),
        "--public-address takes at most 8 addresses"
    );
}
