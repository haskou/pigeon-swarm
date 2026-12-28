// SPDX-License-Identifier: AGPL-3.0-only
//! The rules for the addresses of a hole punch, each at its edge: what is refused stands
//! beside the nearest address that passes.

use super::*;
use crate::peer_cache::test_builders::new_peer;

const PUBLIC: DialPolicy = DialPolicy::Public;
const WITH_INTERNAL: DialPolicy = DialPolicy::PublicPlusInternal;

/// An address with `{peer}` replaced by the id of its node and `{other}` by another id.
struct Named {
    peer: PeerId,
    other: PeerId,
}

impl Named {
    fn new() -> Self {
        Self {
            peer: new_peer(),
            other: new_peer(),
        }
    }

    fn address(&self, text: &str) -> Multiaddr {
        text.replace("{peer}", &self.peer.to_string())
            .replace("{other}", &self.other.to_string())
            .parse()
            .unwrap()
    }

    fn judge(&self, text: &str, policy: DialPolicy) -> Result<(), AddressRefusal> {
        check_address(&self.address(text), self.peer, policy)
    }

    fn judge_all(&self, named: &[&str], own: &[&str]) -> Result<(), AddressRefusal> {
        self.judge_all_under(named, own, PUBLIC)
    }

    fn judge_all_under(
        &self,
        named: &[&str],
        own: &[&str],
        policy: DialPolicy,
    ) -> Result<(), AddressRefusal> {
        let all = |texts: &[&str]| -> Vec<Multiaddr> {
            texts.iter().map(|text| self.address(text)).collect()
        };
        check_named(&all(named), self.peer, policy, &all(own))
    }
}

#[test]
fn an_address_is_tcp_at_one_ip_alone_or_with_the_id_of_its_node() {
    let named = Named::new();
    for good in [
        "/ip4/203.0.114.7/tcp/4001",
        "/ip4/203.0.114.7/tcp/4001/p2p/{peer}",
        "/ip6/2606:4700::7/tcp/4001",
        "/ip6/2606:4700::7/tcp/4001/p2p/{peer}",
    ] {
        assert_eq!(named.judge(good, PUBLIC), Ok(()), "{good}");
    }
    for bad in [
        "/ip4/203.0.114.7/udp/4001/quic-v1",
        "/ip4/203.0.114.7/udp/4001/quic-v1/p2p/{peer}",
        "/ip4/203.0.114.7/udp/4001",
        "/ip4/203.0.114.7/tcp/4001/ws",
        "/ip4/203.0.114.7/tcp/4001/tls/ws/p2p/{peer}",
        "/ip4/203.0.114.7/tcp/4001/p2p/{other}",
        "/ip4/203.0.114.7/tcp/4001/p2p/{peer}/p2p/{peer}",
        "/ip4/203.0.114.7/tcp/4001/p2p/{peer}/tcp/4001",
        "/ip4/203.0.114.7/tcp/4001/p2p/{other}/p2p-circuit/p2p/{peer}",
        "/dns4/node.example/tcp/4001",
        "/dnsaddr/node.example",
        "/ip4/203.0.114.7",
        "/p2p/{peer}",
        "/memory/4001",
    ] {
        let judged = named.judge(bad, PUBLIC);
        assert_eq!(judged, Err(AddressRefusal::Form), "{bad}");
    }
    let empty = check_address(&Multiaddr::empty(), named.peer, PUBLIC);
    assert_eq!(empty, Err(AddressRefusal::Form), "no part at all");
}

#[test]
fn a_port_below_1024_is_refused() {
    let named = Named::new();
    for ip in ["ip4/203.0.114.7", "ip6/2606:4700::7"] {
        for (port, passes) in [
            (1, false),
            (22, false),
            (443, false),
            (1023, false),
            (1024, true),
            (65_535, true),
        ] {
            let judged = named.judge(&format!("/{ip}/tcp/{port}"), PUBLIC);
            let expected = if passes {
                Ok(())
            } else {
                Err(AddressRefusal::Port)
            };
            assert_eq!(judged, expected, "{ip} port {port}");
        }
    }
}

/// The dial filter of the node has the last word on the range, so only its two policies
/// are told apart here.
#[test]
fn an_internal_address_passes_only_where_the_node_dials_internal_ones() {
    let named = Named::new();
    for internal in [
        "/ip4/10.1.2.3/tcp/4001",
        "/ip4/192.168.7.9/tcp/4001",
        "/ip4/100.64.0.9/tcp/4001",
        "/ip6/fd00::9/tcp/4001",
    ] {
        let refused = named.judge(internal, PUBLIC);
        assert!(
            matches!(refused, Err(AddressRefusal::Filter(_))),
            "{internal}: {refused:?}"
        );
        assert_eq!(named.judge(internal, WITH_INTERNAL), Ok(()), "{internal}");
    }
    for never in [
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/169.254.1.1/tcp/4001",
        "/ip6/::1/tcp/4001",
        "/ip6/fe80::1/tcp/4001",
        "/ip6/::ffff:203.0.114.7/tcp/4001",
    ] {
        assert!(named.judge(never, WITH_INTERNAL).is_err(), "{never}");
    }
}

const FOUR: [&str; 4] = [
    "/ip4/203.0.114.7/tcp/4001",
    "/ip4/198.51.99.7/tcp/4001",
    "/ip6/2606:4700::7/tcp/4001",
    "/ip6/2620:fe::7/tcp/4001",
];

#[test]
fn a_message_names_one_to_four_addresses_and_at_most_two_of_an_ip_version() {
    let named = Named::new();
    for count in 1..=4 {
        assert_eq!(named.judge_all(&FOUR[..count], &[]), Ok(()), "{count}");
    }
    assert_eq!(named.judge_all(&FOUR[2..], &[]), Ok(()), "two of IPv6");
    assert_eq!(named.judge_all(&[], &[]), Err(AddressRefusal::None));

    let another = ["/ip4/192.0.3.7/tcp/4001", "/ip6/2001:4860::7/tcp/4001"];
    let third_v4 = [FOUR[0], FOUR[1], another[0]];
    let third_v6 = [FOUR[2], FOUR[3], another[1]];
    let too_many_of_one = Err(AddressRefusal::TooManyOfAFamily);
    assert_eq!(named.judge_all(&third_v4, &[]), too_many_of_one);
    assert_eq!(named.judge_all(&third_v6, &[]), too_many_of_one);

    for fifth in another {
        let five = [FOUR[0], FOUR[1], FOUR[2], FOUR[3], fifth];
        assert_eq!(named.judge_all(&five, &[]), too_many_of_one, "{fifth}");
    }
}

/// The peer cannot learn which one was good, and an honest node never sends a bad one.
#[test]
fn one_refused_address_refuses_all_wherever_it_stands() {
    let named = Named::new();
    let bad = [
        ("/ip4/203.0.114.8/udp/4001/quic-v1", AddressRefusal::Form),
        (
            "/ip4/203.0.114.8/tcp/4001/p2p/{other}",
            AddressRefusal::Form,
        ),
        ("/ip4/203.0.114.8/tcp/443", AddressRefusal::Port),
        ("/ip4/192.0.3.8/tcp/4001", AddressRefusal::OwnNetwork),
    ];
    for (bad, refusal) in bad {
        for place in 0..3 {
            let mut three = vec![FOUR[0], FOUR[2]];
            three.insert(place, bad);
            let judged = named.judge_all(&three, &["/ip4/192.0.3.200/tcp/4001"]);
            assert_eq!(judged, Err(refusal), "{bad} at {place}");
        }
    }
    let internal = [FOUR[0], "/ip4/10.0.0.8/tcp/4001", FOUR[2]];
    assert!(named.judge_all(&internal, &[]).is_err());
}

/// Behind its router a node is inside the firewall of its home: a peer must not send it to
/// the other machines there, nor to the outside of the router.
#[test]
fn an_address_in_a_network_of_this_node_is_refused_and_the_one_beside_it_passes() {
    let named = Named::new();
    let own = [
        "/ip4/203.0.114.200/tcp/4001",
        "/ip6/2606:4700:12:1::5/tcp/4001",
        "/ip4/192.168.1.5/tcp/4001",
        "/ip4/198.51.99.5/udp/4001/quic-v1",
    ];
    for inside in [
        "/ip4/203.0.114.200/tcp/4001",
        "/ip4/203.0.114.0/tcp/9100",
        "/ip4/203.0.114.255/tcp/9100",
        "/ip4/198.51.99.77/tcp/9100",
        "/ip6/2606:4700:12:1::5/tcp/4001",
        "/ip6/2606:4700:12:ffff::9/tcp/9100",
        // The same IPv4 network, written through NAT64.
        "/ip6/64:ff9b::cb00:7207/tcp/9100",
    ] {
        let judged = named.judge_all(&[inside], &own);
        assert!(judged.is_err(), "{inside}: {judged:?}");
        let sole_reason = named.judge(inside, PUBLIC).is_ok();
        if sole_reason {
            assert_eq!(judged, Err(AddressRefusal::OwnNetwork), "{inside}");
        }
    }
    for beside in [
        "/ip4/203.0.113.255/tcp/9100",
        "/ip4/203.0.115.0/tcp/9100",
        "/ip6/2606:4700:11:ffff::9/tcp/9100",
        "/ip6/2606:4700:13::9/tcp/9100",
    ] {
        let judged = named.judge_all(&[beside], &own);
        assert_eq!(judged, named.judge(beside, PUBLIC), "{beside}");
    }
    let passes = named.judge_all(&["/ip4/203.0.115.0/tcp/9100"], &own);
    assert_eq!(passes, Ok(()), "a neighbour that the filter lets through");
}

/// In a network that is private by construction all nodes may share one /24.
#[test]
fn where_internal_addresses_are_dialed_only_the_own_one_is_refused_among_them() {
    let named = Named::new();
    let own = [
        "/ip4/10.0.0.5/tcp/4001",
        "/ip6/fd00:1::5/tcp/4001",
        "/ip4/203.0.114.200/tcp/4001",
    ];
    let judge = |address: &str| named.judge_all_under(&[address], &own, WITH_INTERNAL);

    for neighbour in ["/ip4/10.0.0.6/tcp/4001", "/ip6/fd00:1::6/tcp/4001"] {
        assert_eq!(judge(neighbour), Ok(()), "{neighbour}");
    }
    for refused in [
        "/ip4/10.0.0.5/tcp/4001",
        "/ip4/10.0.0.5/tcp/9100",
        "/ip6/fd00:1::5/tcp/9100",
        "/ip4/203.0.114.7/tcp/4001",
    ] {
        assert_eq!(judge(refused), Err(AddressRefusal::OwnNetwork), "{refused}");
    }
}
