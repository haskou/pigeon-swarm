// SPDX-License-Identifier: AGPL-3.0-only
//! One case per refusal of the class, at the first and the last address of its
//! range, and the neighbours just outside it, so a range that is too wide or
//! too narrow fails.

use std::net::IpAddr;

use super::{
    ClassRefusal, in_broadcast_class, in_multicast_class, in_unspecified_class, refused_class,
};

const PORT: u16 = 4001;

fn refusal(text: &str) -> Option<ClassRefusal> {
    refused_class(text.parse::<IpAddr>().unwrap(), PORT)
}

#[test]
fn port_zero_is_refused_on_a_public_address() {
    let address: IpAddr = "1.2.3.4".parse().unwrap();
    assert_eq!(refused_class(address, 0), Some(ClassRefusal::PortZero));
    assert_eq!(refused_class(address, 1), None);
    assert_eq!(refused_class(address, u16::MAX), None);
}

#[test]
fn the_unspecified_addresses_are_refused() {
    assert_eq!(refusal("0.0.0.0"), Some(ClassRefusal::Unspecified));
    assert_eq!(refusal("::"), Some(ClassRefusal::Unspecified));
    assert_eq!(refusal("0.0.0.1"), None);
}

#[test]
fn loopback_is_refused_at_both_ends_of_its_range() {
    assert_eq!(refusal("127.0.0.0"), Some(ClassRefusal::Loopback));
    assert_eq!(refusal("127.255.255.255"), Some(ClassRefusal::Loopback));
    assert_eq!(refusal("::1"), Some(ClassRefusal::Loopback));
    assert_eq!(refusal("126.255.255.255"), None);
    assert_eq!(refusal("128.0.0.0"), None);
    assert_eq!(refusal("::2"), None);
}

#[test]
fn multicast_is_refused_at_both_ends_of_its_range() {
    assert_eq!(refusal("224.0.0.0"), Some(ClassRefusal::Multicast));
    assert_eq!(refusal("239.255.255.255"), Some(ClassRefusal::Multicast));
    assert_eq!(refusal("ff00::"), Some(ClassRefusal::Multicast));
    assert_eq!(
        refusal("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        Some(ClassRefusal::Multicast)
    );
    assert_eq!(refusal("223.255.255.255"), None);
    assert_eq!(refusal("feff:ffff::1"), None);
}

#[test]
fn the_ipv4_broadcast_address_is_refused() {
    assert_eq!(refusal("255.255.255.255"), Some(ClassRefusal::Broadcast));
    assert_eq!(refusal("255.255.255.254"), None);
}

#[test]
fn link_local_is_refused_at_both_ends_of_its_range() {
    assert_eq!(refusal("169.254.0.0"), Some(ClassRefusal::LinkLocal));
    assert_eq!(refusal("169.254.255.255"), Some(ClassRefusal::LinkLocal));
    assert_eq!(refusal("fe80::"), Some(ClassRefusal::LinkLocal));
    assert_eq!(
        refusal("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        Some(ClassRefusal::LinkLocal)
    );
    assert_eq!(refusal("169.253.255.255"), None);
    assert_eq!(refusal("169.255.0.0"), None);
    assert_eq!(refusal("fe7f:ffff::1"), None);
    assert_eq!(refusal("fec0::1"), None);
}

#[test]
fn ipv4_mapped_ipv6_is_refused_at_both_ends_of_its_range() {
    assert_eq!(refusal("::ffff:0.0.0.0"), Some(ClassRefusal::Ipv4Mapped));
    assert_eq!(refusal("::ffff:1.2.3.4"), Some(ClassRefusal::Ipv4Mapped));
    assert_eq!(
        refusal("::ffff:255.255.255.255"),
        Some(ClassRefusal::Ipv4Mapped)
    );
    assert_eq!(refusal("::fffe:1.2.3.4"), None);
    assert_eq!(refusal("::1:ffff:1.2.3.4"), None);
}

#[test]
fn private_and_global_addresses_are_outside_the_class() {
    for outside in [
        "1.2.3.4",
        "10.0.0.1",
        "100.64.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "2a00:1450::1",
        "fd00::1",
    ] {
        assert_eq!(refusal(outside), None, "{outside}");
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn the_unspecified_predicate_holds_for_both_families_only() {
    assert!(in_unspecified_class(ip("0.0.0.0")));
    assert!(in_unspecified_class(ip("::")));
    assert!(!in_unspecified_class(ip("0.0.0.1")));
    assert!(!in_unspecified_class(ip("::1")));
    assert!(!in_unspecified_class(ip("::ffff:0.0.0.0")));
}

#[test]
fn the_multicast_predicate_holds_at_both_ends_of_both_ranges() {
    for inside in ["224.0.0.0", "239.255.255.255", "ff00::", "ffff::1"] {
        assert!(in_multicast_class(ip(inside)), "{inside}");
    }
    for outside in ["223.255.255.255", "240.0.0.0", "feff:ffff::1"] {
        assert!(!in_multicast_class(ip(outside)), "{outside}");
    }
}

#[test]
fn the_broadcast_predicate_is_the_one_ipv4_address() {
    assert!(in_broadcast_class(ip("255.255.255.255")));
    assert!(!in_broadcast_class(ip("255.255.255.254")));
    assert!(!in_broadcast_class(ip(
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    )));
    assert!(!in_broadcast_class(ip("::ffff:255.255.255.255")));
}
