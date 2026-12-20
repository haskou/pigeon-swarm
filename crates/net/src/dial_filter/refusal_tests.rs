// SPDX-License-Identifier: AGPL-3.0-only
//! What a refusal says: the reason for each kind of address, so a log line
//! shows why a dial was not made.

use libp2p::Multiaddr;

use super::{DialPolicy, DialRefused, check_dial};

fn refusal(text: &str) -> DialRefused {
    let address: Multiaddr = text.parse().unwrap();
    check_dial(&address, DialPolicy::Public).unwrap_err()
}

#[test]
fn a_range_refusal_names_the_range() {
    assert_eq!(
        refusal("/ip4/10.1.2.3/tcp/4001").to_string(),
        "address in RFC 1918 10.0.0.0/8"
    );
    assert_eq!(
        refusal("/ip6/2001:db8::1/tcp/4001").to_string(),
        "address in documentation 2001:db8::/32"
    );
}

#[test]
fn a_class_refusal_and_a_shape_refusal_say_which_they_are() {
    assert_eq!(
        refusal("/ip4/127.0.0.1/tcp/4001").to_string(),
        "an address that no other machine can reach"
    );
    assert_eq!(
        refusal("/dns4/example.org/tcp/4001").to_string(),
        "not an IP address with a port"
    );
}
