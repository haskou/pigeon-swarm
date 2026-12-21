// SPDX-License-Identifier: AGPL-3.0-only
//! The public-network dial filter (ADR 0015 "What the gateway dials"): one
//! refused case per range, at the first and the last address of the range and
//! with the neighbours just outside it admitted, so a range that is too wide or
//! too narrow fails. The override admits RFC 1918, ULA and CGNAT only.

use libp2p::Multiaddr;

use super::{DialPolicy, check_dial};

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

/// `/ip4/<ip>/tcp/4001`, or `/ip6/<ip>/tcp/4001` for a text with a colon.
fn tcp_at(ip: &str) -> Multiaddr {
    if ip.contains(':') {
        address(&format!("/ip6/{ip}/tcp/4001"))
    } else {
        address(&format!("/ip4/{ip}/tcp/4001"))
    }
}

fn admitted(ip: &str, policy: DialPolicy) -> bool {
    check_dial(&tcp_at(ip), policy).is_ok()
}

/// Every address of `inside` is refused under both policies, and every
/// address of `outside` is admitted by the default.
fn refused_always(inside: &[&str], outside: &[&str]) {
    for ip in inside {
        assert!(!admitted(ip, DialPolicy::Public), "default admits {ip}");
        assert!(
            !admitted(ip, DialPolicy::PublicPlusInternal),
            "override admits {ip}"
        );
    }
    for ip in outside {
        assert!(admitted(ip, DialPolicy::Public), "default refuses {ip}");
    }
}

/// Every address of `inside` is refused by the default and admitted by the
/// override; every address of `outside` is admitted by the default.
fn refused_by_default_only(inside: &[&str], outside: &[&str]) {
    for ip in inside {
        assert!(!admitted(ip, DialPolicy::Public), "default admits {ip}");
        assert!(
            admitted(ip, DialPolicy::PublicPlusInternal),
            "override refuses {ip}"
        );
    }
    for ip in outside {
        assert!(admitted(ip, DialPolicy::Public), "default refuses {ip}");
    }
}

// --- public addresses -----------------------------------------------------------

#[test]
fn a_global_address_is_admitted_on_tcp_and_quic() {
    for text in [
        "/ip4/1.1.1.1/tcp/4001",
        "/ip4/1.1.1.1/udp/4001/quic-v1",
        "/ip6/2a00:1450::1/tcp/4001",
        "/ip6/2a00:1450::1/udp/4001/quic-v1",
        "/ip4/1.1.1.1/tcp/4001/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
    ] {
        assert!(
            check_dial(&address(text), DialPolicy::Public).is_ok(),
            "{text}"
        );
    }
    assert!(check_dial(&address("/ip4/127.0.0.1/tcp/4001"), DialPolicy::Public).is_err());
}

// --- the address class of the networks design, section 4.3.3.1, always refused ---

#[test]
fn port_zero_is_refused() {
    for text in [
        "/ip4/1.1.1.1/tcp/0",
        "/ip4/1.1.1.1/udp/0/quic-v1",
        "/ip6/2a00:1450::1/tcp/0",
    ] {
        assert!(
            check_dial(&address(text), DialPolicy::Public).is_err(),
            "{text}"
        );
        assert!(
            check_dial(&address(text), DialPolicy::PublicPlusInternal).is_err(),
            "{text}"
        );
    }
    assert!(check_dial(&address("/ip4/1.1.1.1/tcp/1"), DialPolicy::Public).is_ok());
}

#[test]
fn this_network_0_0_0_0_slash_8_is_refused() {
    refused_always(&["0.0.0.0", "0.255.255.255"], &["1.0.0.0"]);
}

#[test]
fn the_ipv6_unspecified_address_is_refused() {
    refused_always(&["::"], &["2a00:1450::"]);
}

#[test]
fn ipv4_loopback_is_refused() {
    refused_always(
        &["127.0.0.0", "127.0.0.1", "127.255.255.255"],
        &["126.255.255.255", "128.0.0.0"],
    );
}

#[test]
fn ipv6_loopback_is_refused() {
    refused_always(&["::1"], &[]);
}

#[test]
fn ipv4_multicast_is_refused() {
    refused_always(&["224.0.0.0", "239.255.255.255"], &["223.255.255.255"]);
}

#[test]
fn ipv6_multicast_is_refused() {
    refused_always(
        &[
            "ff00::",
            "ff02::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ],
        &[],
    );
}

#[test]
fn the_ipv4_broadcast_address_is_refused() {
    refused_always(&["255.255.255.255"], &[]);
}

#[test]
fn ipv4_link_local_is_refused() {
    refused_always(
        &["169.254.0.0", "169.254.255.255"],
        &["169.253.255.255", "169.255.0.0"],
    );
}

#[test]
fn ipv6_link_local_is_refused() {
    refused_always(&["fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"], &[]);
}

#[test]
fn ipv4_mapped_ipv6_is_refused_whatever_it_maps() {
    refused_always(
        &[
            "::ffff:1.1.1.1",
            "::ffff:10.0.0.1",
            "::ffff:0.0.0.0",
            "::ffff:255.255.255.255",
        ],
        &[],
    );
}

#[test]
fn ipv4_compatible_ipv6_slash_96_is_refused_whatever_it_embeds() {
    // RFC 4291 section 2.5.5.1, deprecated: `::a.b.c.d`. `::7f00:1` embeds
    // 127.0.0.1 and `::a00:1` embeds 10.0.0.1, which a stack that still maps
    // the form would reach; `::101:101` embeds the global 1.1.1.1 and is still
    // refused, the IPv4 form is the one to write. `::ffff:ffff` is the last
    // address of the range, one `/96` below the IPv4-mapped `::ffff:0:0`. No
    // neighbour is admitted: the next address up is IETF-reserved `::/8`.
    refused_always(
        &[
            "::2",
            "::1:0",
            "::7f00:1",
            "::a00:1",
            "::ac10:1",
            "::c0a8:1",
            "::6440:1",
            "::101:101",
            "::ffff:ffff",
        ],
        &[],
    );
}

#[test]
fn nat64_64_ff9b_slash_96_is_refused_when_its_embedded_ipv4_is_refused() {
    // RFC 6052 section 3.1: the well-known prefix never represents a
    // non-global IPv4 address, so a translator that still maps
    // `64:ff9b::a00:1` would dial 10.0.0.1. The override admits RFC 1918 and
    // CGNAT written as IPv4 only, never behind this prefix. The first and the
    // last address embed 0.0.0.0 and 255.255.255.255.
    refused_always(
        &[
            "64:ff9b::",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::ac10:1",
            "64:ff9b::c0a8:1",
            "64:ff9b::6440:1",
            "64:ff9b::a9fe:1",
            "64:ff9b::c000:201",
            "64:ff9b::e000:1",
            "64:ff9b::f000:1",
            "64:ff9b::ffff:ffff",
        ],
        &["64:ff9b::808:808", "64:ff9b::101:101"],
    );
    assert!(admitted("64:ff9b::808:808", DialPolicy::PublicPlusInternal));
}

// --- internal ranges: refused by default, admitted by the override ------------------

#[test]
fn rfc_1918_10_slash_8_is_refused_by_default() {
    refused_by_default_only(
        &["10.0.0.0", "10.255.255.255"],
        &["9.255.255.255", "11.0.0.0"],
    );
}

#[test]
fn rfc_1918_172_16_slash_12_is_refused_by_default() {
    refused_by_default_only(
        &["172.16.0.0", "172.31.255.255"],
        &["172.15.255.255", "172.32.0.0"],
    );
}

#[test]
fn rfc_1918_192_168_slash_16_is_refused_by_default() {
    refused_by_default_only(
        &["192.168.0.0", "192.168.255.255"],
        &["192.167.255.255", "192.169.0.0"],
    );
}

#[test]
fn unique_local_fc00_slash_7_is_refused_by_default() {
    refused_by_default_only(
        &["fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
        &["fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
    );
}

#[test]
fn cgnat_100_64_slash_10_is_refused_by_default() {
    refused_by_default_only(
        &["100.64.0.0", "100.127.255.255"],
        &["100.63.255.255", "100.128.0.0"],
    );
}

// --- the rest of the list: refused even with the override ------------------------------

#[test]
fn documentation_192_0_2_slash_24_is_refused() {
    refused_always(&["192.0.2.0", "192.0.2.255"], &["192.0.1.255", "192.0.3.0"]);
}

#[test]
fn documentation_198_51_100_slash_24_is_refused() {
    refused_always(
        &["198.51.100.0", "198.51.100.255"],
        &["198.51.99.255", "198.51.101.0"],
    );
}

#[test]
fn documentation_203_0_113_slash_24_is_refused() {
    refused_always(
        &["203.0.113.0", "203.0.113.255"],
        &["203.0.112.255", "203.0.114.0"],
    );
}

#[test]
fn documentation_2001_db8_slash_32_is_refused() {
    refused_always(
        &["2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"],
        &["2001:db9::1"],
    );
}

#[test]
fn documentation_3fff_slash_20_is_refused() {
    refused_always(
        &["3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"],
        &["3fff:1000::1"],
    );
}

#[test]
fn six_to_four_2002_slash_16_is_refused_whatever_it_embeds() {
    // 2002:0101:0101:: embeds the global 1.1.1.1 and is still refused.
    refused_always(
        &[
            "2002::",
            "2002:101:101::1",
            "2002:a00:1::1",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ],
        &["2003::1"],
    );
}

#[test]
fn teredo_2001_slash_32_is_refused() {
    refused_always(&["2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff"], &[]);
}

#[test]
fn ietf_protocol_assignments_2001_slash_23_are_refused() {
    refused_always(&["2001:1ff::1", "2001:100::1"], &["2001:200::1"]);
}

#[test]
fn ipv6_benchmarking_2001_2_slash_48_is_refused() {
    refused_always(&["2001:2::", "2001:2:0:ffff:ffff:ffff:ffff:ffff"], &[]);
}

#[test]
fn deprecated_orchid_2001_10_slash_28_is_refused() {
    refused_always(&["2001:10::", "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff"], &[]);
}

#[test]
fn ietf_protocol_assignments_192_0_0_slash_24_are_refused() {
    refused_always(
        &["192.0.0.0", "192.0.0.8", "192.0.0.170", "192.0.0.255"],
        &["191.255.255.255"],
    );
}

#[test]
fn deprecated_6to4_relay_anycast_192_88_99_slash_24_is_refused() {
    refused_always(
        &["192.88.99.0", "192.88.99.2", "192.88.99.255"],
        &["192.88.98.255", "192.88.100.0"],
    );
}

#[test]
fn ipv4_benchmarking_198_18_slash_15_is_refused() {
    refused_always(
        &["198.18.0.0", "198.19.255.255"],
        &["198.17.255.255", "198.20.0.0"],
    );
}

#[test]
fn reserved_240_slash_4_is_refused() {
    refused_always(&["240.0.0.0", "255.255.255.254"], &["223.255.255.255"]);
}

#[test]
fn local_use_translation_64_ff9b_1_slash_48_is_refused() {
    refused_always(&["64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"], &[]);
}

#[test]
fn discard_only_100_slash_64_is_refused() {
    refused_always(&["100::", "100::ffff:ffff:ffff:ffff"], &[]);
}

#[test]
fn dummy_ipv6_prefix_100_0_0_1_slash_64_is_refused() {
    refused_always(&["100:0:0:1::", "100:0:0:1:ffff:ffff:ffff:ffff"], &[]);
}

#[test]
fn srv6_sids_5f00_slash_16_are_refused() {
    refused_always(
        &["5f00::", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],
        &["5f01::1"],
    );
}

// --- what the filter cannot judge ------------------------------------------------------

#[test]
fn an_address_without_an_ip_literal_is_refused() {
    // A name resolves after the filter ran, so it could point anywhere,
    // loopback included.
    for text in [
        "/dns4/example.org/tcp/4001",
        "/dns6/example.org/tcp/4001",
        "/dns/example.org/tcp/4001",
        "/dnsaddr/example.org",
        "/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA",
    ] {
        assert!(
            check_dial(&address(text), DialPolicy::Public).is_err(),
            "{text}"
        );
        assert!(
            check_dial(&address(text), DialPolicy::PublicPlusInternal).is_err(),
            "{text}"
        );
    }
}

#[test]
fn an_address_without_a_port_is_refused() {
    for text in ["/ip4/1.1.1.1", "/ip6/2a00:1450::1"] {
        assert!(
            check_dial(&address(text), DialPolicy::Public).is_err(),
            "{text}"
        );
    }
}

#[test]
fn the_default_policy_refuses_internal_ranges() {
    assert_eq!(DialPolicy::default(), DialPolicy::Public);
}
