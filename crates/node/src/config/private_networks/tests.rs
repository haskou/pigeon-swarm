// SPDX-License-Identifier: AGPL-3.0-only
//! Which flags describe private networks, the share of the connections that the networks
//! take, and the handshake slots that they keep for their listed peers.

use std::net::Ipv6Addr;

use clap::Parser as _;
use libp2p::swarm::ConnectionId;

use super::*;
use crate::config::test_support::private_peers;
use crate::connection_gate::{ConnectionLedger, GateLimits, Refusal};

/// Two valid peer ids.
const PEERS: [&str; 2] = [
    "12D3KooWGzxzKZYveHXtpG6AsrUJBcWxHBFS2HsEoGTxrMLvKXtf",
    "12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp",
];

fn parsed(arguments: &[&str]) -> Config {
    Config::try_parse_from([&["pigeon-node"], arguments].concat()).unwrap()
}

/// The refusal of `arguments`, which the start-up validation gives too.
fn refusal(arguments: &[&str]) -> PrivateNetworksError {
    let config = parsed(arguments);
    let error = config.private_networks().unwrap_err();
    assert_eq!(
        config.validate().unwrap_err(),
        pigeon_platform::error_chain::chain_text(&error)
    );
    error
}

fn with_network(arguments: &[&str]) -> Vec<String> {
    [&["--private-network", "0a"], arguments]
        .concat()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn refusal_of(flag: &str, value: &str) -> PrivateNetworksError {
    let arguments = with_network(&[flag, value]);
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    refusal(&arguments)
}

/// `count` networks with the share `share`, or the default share.
fn sharing(count: usize, share: Option<&str>) -> Config {
    let ids: Vec<String> = (1..=count).map(|id| format!("{id:02x}")).collect();
    let ids = ids.join(",");
    let mut arguments = vec!["--private-network", &ids];
    if let Some(share) = share {
        arguments.extend(["--private-max-incoming-connections", share]);
    }
    parsed(&arguments)
}

/// A peer of the network `0a` on port `port`.
fn peer_value(port: usize, peer: &str) -> String {
    format!("0a=/ip4/192.0.2.1/tcp/{port}/p2p/{peer}")
}

#[test]
fn a_node_has_no_private_network_unless_its_owner_lists_one() {
    let config = parsed(&[]);
    assert_eq!(config.private_networks(), Ok(Vec::new()));
    assert_eq!(config.public_incoming_connections(), 118);
    assert_eq!(config.gate_limits(), config.node_gate_limits());
}

#[test]
fn each_network_has_its_id_its_instance_name_its_address_and_its_peers() {
    let peer = peer_value(4001, PEERS[0]);
    let config = parsed(&[
        "--private-network",
        "0a",
        "--private-network",
        "00ff",
        "--private-listen",
        "00ff=/ip6/::1/tcp/29200",
        "--private-peer",
        &peer,
    ]);
    config.validate().unwrap();
    let networks = config.private_networks().unwrap();
    let ids: Vec<_> = networks.iter().map(|one| one.id().as_bytes()).collect();
    assert_eq!(ids, [&[0x0a][..], &[0x00, 0xff]]);
    // SHA-256 of the byte 0x0a.
    assert_eq!(
        networks[0].instance_name().as_str(),
        "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b"
    );
    assert_eq!(networks[0].listen().to_string(), "/ip4/0.0.0.0/tcp/0");
    assert_eq!(networks[1].listen().to_string(), "/ip6/::1/tcp/29200");
    let peers: Vec<_> = networks[0]
        .peers()
        .iter()
        .map(|peer| (peer.addr.to_string(), peer.peer_id.to_string()))
        .collect();
    assert_eq!(peers, [(peer[3..].to_owned(), PEERS[0].to_owned())]);
    assert_eq!(networks[1].peers(), []);
}

#[test]
fn a_network_id_has_one_text_form() {
    let longest = "ab".repeat(MAX_NETWORK_ID_BYTES);
    assert_eq!(
        parsed(&["--private-network", &longest])
            .private_networks()
            .unwrap()
            .len(),
        1
    );
    let too_long = "ab".repeat(MAX_NETWORK_ID_BYTES + 1);
    // `public` is the name of the public instance, never of a private network.
    for id in ["", "0", "0A", "aB", "0g", "public", " 0a", &too_long] {
        assert_eq!(
            refusal(&["--private-network", id]),
            PrivateNetworksError::BadNetworkId { flag: NETWORK },
            "{id:?}"
        );
    }
}

#[test]
fn the_public_network_is_not_a_private_one() {
    assert_eq!(
        refusal(&["--private-network", "7075626c6963"]),
        PrivateNetworksError::PublicNetwork
    );
}

#[test]
fn a_network_takes_no_mailbox_unless_its_owner_says_how_many() {
    let config = parsed(&[
        "--private-network",
        "0a,0b",
        "--private-max-mailboxes",
        "0b=7",
    ]);
    let quotas: Vec<_> = config
        .private_networks()
        .unwrap()
        .iter()
        .map(PrivateNetwork::max_mailboxes)
        .collect();
    assert_eq!(quotas, [None, NonZeroU64::new(7)]);
}

#[test]
fn the_most_mailboxes_of_a_network_is_one_number_above_zero() {
    for (value, refused) in [
        (
            "7",
            PrivateNetworksError::NoValue {
                flag: MAX_MAILBOXES,
                value: "<number>",
            },
        ),
        (
            "0b=7",
            PrivateNetworksError::UnknownNetwork {
                flag: MAX_MAILBOXES,
            },
        ),
        ("0a=0", PrivateNetworksError::BadMailboxes),
        ("0a=-1", PrivateNetworksError::BadMailboxes),
        ("0a=", PrivateNetworksError::BadMailboxes),
        ("0a=7,0a=7", PrivateNetworksError::DuplicateMailboxes),
    ] {
        assert_eq!(refusal_of(MAX_MAILBOXES, value), refused, "{value}");
    }
}

#[test]
fn a_network_is_listed_once() {
    assert_eq!(
        refusal(&["--private-network", "0a,0b,0a"]),
        PrivateNetworksError::DuplicateNetwork
    );
}

#[test]
fn an_address_belongs_to_a_listed_network() {
    let tail = format!("/ip4/192.0.2.1/tcp/4001/p2p/{}", PEERS[0]);
    for flag in [LISTEN, PEER] {
        assert_eq!(
            refusal_of(flag, &tail),
            PrivateNetworksError::NoValue {
                flag,
                value: ADDRESS
            }
        );
        assert_eq!(
            refusal_of(flag, &format!("0A={tail}")),
            PrivateNetworksError::BadNetworkId { flag }
        );
        assert_eq!(
            refusal_of(flag, &format!("0b={tail}")),
            PrivateNetworksError::UnknownNetwork { flag }
        );
    }
}

#[test]
fn a_network_listens_on_one_tcp_address() {
    for address in [
        "",
        "/ip4/0.0.0.0",
        "/ip4/0.0.0.0/udp/0/quic-v1",
        "/ip4/0.0.0.0/tcp/0/ws",
        "/dns/example.org/tcp/4001",
        "/tcp/4001",
    ] {
        assert_eq!(
            refusal_of(LISTEN, &format!("0a={address}")),
            PrivateNetworksError::BadListen,
            "{address:?}"
        );
    }
    assert_eq!(
        refusal_of(LISTEN, "0a=/ip4/0.0.0.0/tcp/1,0a=/ip6/::/tcp/1"),
        PrivateNetworksError::DuplicateListen
    );
}

#[test]
fn a_peer_is_an_address_that_the_deny_gate_lets_the_node_dial() {
    assert_eq!(
        refusal_of(PEER, "0a=/ip4/192.0.2.1/tcp/4001"),
        PrivateNetworksError::BadPeer
    );
    let id = PEERS[0];
    assert_eq!(
        refusal_of(PEER, &format!("0a=/dns/example.org/tcp/4001/p2p/{id}")),
        PrivateNetworksError::RefusedPeer(AddressRefusal::NotPlainTcp)
    );
    assert_eq!(
        refusal_of(PEER, &peer_value(0, id)),
        PrivateNetworksError::RefusedPeer(AddressRefusal::PortZero)
    );
    let twice = format!("{},{}", peer_value(1, id), peer_value(2, id));
    assert_eq!(
        refusal_of(PEER, &twice),
        PrivateNetworksError::DuplicatePeer
    );
}

#[test]
fn a_network_lists_at_most_8_peers() {
    let peers: Vec<String> = (1..=MAX_PRIVATE_PEERS + 1)
        .map(|port| peer_value(port, &PeerId::random().to_string()))
        .collect();
    let of = |count: usize| {
        let value = peers[..count].join(",");
        parsed(&["--private-network", "0a", "--private-peer", &value]).private_networks()
    };
    assert_eq!(MAX_PRIVATE_PEERS, 8);
    assert_eq!(of(8).unwrap()[0].peers().len(), 8);
    assert_eq!(of(9), Err(PrivateNetworksError::TooManyPeers));
}

#[test]
fn the_share_of_a_network_is_above_the_number_of_its_peers() {
    let peers = format!("{},{}", peer_value(1, PEERS[0]), peer_value(1, PEERS[1]));
    let with_share = |share: &str| {
        parsed(&[
            "--private-network",
            "0a,0b",
            "--private-peer",
            &peers,
            "--private-max-incoming-connections",
            share,
        ])
        .private_networks()
        .map(|networks| networks.len())
    };
    assert_eq!(with_share("3"), Ok(2));
    assert_eq!(
        with_share("2"),
        Err(PrivateNetworksError::NoRoomForPeers { peers: 2 })
    );
    assert_eq!(
        refusal(&[
            "--private-network",
            "0a",
            "--private-max-incoming-connections",
            "0"
        ]),
        PrivateNetworksError::NoRoomForPeers { peers: 0 }
    );
}

#[test]
fn the_public_instance_keeps_at_least_half_of_the_connections() {
    let refused = |networks, largest| Err(PrivateNetworksError::PublicShare { largest, networks });
    let of = |count, share| {
        sharing(count, share)
            .private_networks()
            .map(|all| all.len())
    };
    // The default share of 16 out of 118: three networks take 48, four take 64.
    assert_eq!(of(2, None), Ok(2));
    assert_eq!(of(3, None), Ok(3));
    assert_eq!(of(4, None), refused(4, 14));
    // Three networks: 19 each leaves 61, 20 each leaves 58, under half of 118.
    assert_eq!(of(3, Some("18")), Ok(3));
    assert_eq!(of(3, Some("19")), Ok(3));
    assert_eq!(of(3, Some("20")), refused(3, 19));
    // One network may take the half itself.
    assert_eq!(of(1, Some("59")), Ok(1));
    assert_eq!(of(1, Some("60")), refused(1, 59));
    assert_eq!(of(1, Some("4294967295")), refused(1, 59));
    assert_eq!(of(3, Some("4294967295")), refused(3, 19));
}

#[test]
fn the_instances_of_a_node_share_its_one_total() {
    let config = sharing(3, None);
    config.validate().unwrap();
    let private: u32 = config
        .private_networks()
        .unwrap()
        .iter()
        .map(|network| {
            let gate = config.private_gate_config(network).unwrap();
            gate.limits.max_established_incoming
        })
        .sum();
    let public = config.gate_limits().unwrap().max_established_incoming;
    assert_eq!((public, private), (70, 48));
    assert_eq!(public + private, config.max_incoming_connections);
    // The notice streams of the public instance follow its own connections.
    assert_eq!(config.notify_limits().unwrap().per_node(), 35);
}

#[test]
fn the_public_limits_beside_private_networks_are_those_of_the_threat_model() {
    // Threat model 2.9: the source addresses that hold the slots of strangers with
    // no peer listed and with the whole reserve of 15, and the `/48`s that lock
    // out one IPv6 `/32`.
    let of = |networks| {
        let config = sharing(networks, None);
        let gate = config.gate_limits().unwrap();
        let (total, one) = (gate.max_established_incoming, gate.max_incoming_per_prefix);
        (
            total,
            total.div_ceil(one),
            (total - gate.peer_reserved_slots).div_ceil(one),
            gate.max_incoming_per_ipv6_32,
            gate.max_incoming_per_ipv6_32
                .div_ceil(gate.max_incoming_per_ipv6_48),
            config.notify_limits().unwrap().per_node(),
        )
    };
    assert_eq!(of(1), (102, 7, 6, 55, 4, 51));
    assert_eq!(of(2), (86, 6, 5, 46, 3, 43));
    assert_eq!(of(3), (70, 5, 4, 37, 3, 35));
}

/// Opens connections of unlisted peers from the IPv6 `/32` number `allocation`,
/// 16 from each of its `/48`s, until `ledger` refuses one: how many it holds and
/// why it refused.
fn fill_from_one_ipv6_32(ledger: &mut ConnectionLedger, allocation: u16) -> (usize, Refusal) {
    for held in 0..=u8::MAX {
        let id = ConnectionId::new_unchecked(usize::from(allocation) * 1000 + usize::from(held));
        let site = u16::from(held / 16);
        let source = Ipv6Addr::new(0x2001, 0x0db8 + allocation, site, 0, 0, 0, 0, 1);
        let source = Multiaddr::from(source).with(Protocol::Tcp(4001));
        let admitted = ledger
            .admit_pending(id, &source)
            .and_then(|()| ledger.admit_established_inbound(id, PeerId::random()));
        if let Err(refusal) = admitted {
            return (usize::from(held), refusal);
        }
    }
    panic!("one IPv6 /32 is never refused");
}

#[test]
fn one_ipv6_32_never_holds_the_stranger_slots_beside_three_networks_and_two_do() {
    // The public instance keeps 70; the reserve is one slot a peer, at most 15.
    for (count, strangers) in [(0, 70), (6, 64), (15, 55)] {
        let peers: Vec<String> = (0..count)
            .map(|_| format!("/ip4/192.0.2.1/tcp/1/p2p/{}", PeerId::random()))
            .collect();
        let mut arguments = vec!["--private-network", "0a,0b,0c"];
        for peer in &peers {
            arguments.extend(["--peer", peer]);
        }
        let config = parsed(&arguments);
        config.validate().unwrap();
        let gate = config.gate_config().unwrap();
        let mut ledger = ConnectionLedger::new(gate.limits, gate.configured_peers);
        // 64 of 118 is 37 of 70.
        let first = fill_from_one_ipv6_32(&mut ledger, 0);
        assert_eq!(first, (37, Refusal::PerAllocation), "{count} peers");
        let second = fill_from_one_ipv6_32(&mut ledger, 1);
        assert_eq!(
            second,
            (strangers - 37, Refusal::EstablishedIncoming),
            "{count} peers"
        );
    }
}

#[test]
fn the_dials_of_a_network_come_out_of_its_share() {
    let peers = format!("{},{}", peer_value(1, PEERS[0]), peer_value(1, PEERS[1]));
    let config = parsed(&[
        "--private-network",
        "0a",
        "--private-peer",
        &peers,
        "--peer-reserved-slots",
        "15",
    ]);
    config.validate().unwrap();
    let networks = config.private_networks().unwrap();
    let gate = config.private_gate_config(&networks[0]).unwrap();
    assert_eq!(gate.limits.max_established_incoming, 14);
    assert!(gate.configured_peers.is_empty());
}

#[test]
fn no_share_of_a_source_is_above_the_share_of_the_network() {
    let config = sharing(1, None);
    let networks = config.private_networks().unwrap();
    let node = config.node_gate_limits().unwrap();
    let private = config.private_gate_config(&networks[0]).unwrap().limits;
    let expected = GateLimits {
        max_established_incoming: 16,
        max_incoming_per_ipv6_32: 16,
        max_pending_per_ipv6_32: 16,
        ..node
    };
    // At the defaults only the caps of an IPv6 `/32`, 64 and 32, are above 16.
    assert_eq!(private, expected);
}

/// One connection of host number `host` of a range that no list names.
fn stranger(host: u32) -> Multiaddr {
    let address = u32::from(std::net::Ipv4Addr::new(198, 18, 0, 0)) + host;
    Multiaddr::from(std::net::Ipv4Addr::from(address)).with(Protocol::Tcp(4001))
}

/// Opens handshakes until the pool of `ledger` refuses one, `share` from each address:
/// how many slots they hold and how many addresses it took.
fn fill_with_strangers(ledger: &mut ConnectionLedger, share: u32) -> (u32, u32) {
    for held in 0..1_000 {
        let id = ConnectionId::new_unchecked(usize::try_from(held).unwrap());
        if let Err(refusal) = ledger.admit_pending(id, &stranger(held / share)) {
            assert_eq!(refusal, Refusal::PendingIncoming, "after {held}");
            return (held, held.div_ceil(share));
        }
    }
    panic!("the pool never fills");
}

/// The ledger of the one private network of `arguments`, as the node builds it.
fn private_ledger(arguments: &[&str]) -> ConnectionLedger {
    let config = parsed(arguments);
    config.validate().unwrap();
    let networks = config.private_networks().unwrap();
    ConnectionLedger::from_config(config.private_gate_config(&networks[0]).unwrap())
}

#[test]
fn each_private_network_lists_the_addresses_of_its_own_peers_only() {
    // Two peers of `0a` behind one address, and one peer of `0b`.
    let peers = [
        format!("0a=/ip4/192.0.2.1/tcp/1/p2p/{}", PeerId::random()),
        format!("0a=/ip4/192.0.2.1/tcp/2/p2p/{}", PeerId::random()),
        format!("0b=/ip4/192.0.2.2/tcp/1/p2p/{}", PeerId::random()),
    ]
    .join(",");
    let config = parsed(&["--private-network", "0a,0b", "--private-peer", &peers]);
    config.validate().unwrap();
    let networks = config.private_networks().unwrap();
    let kept: Vec<(bool, bool, u32)> = networks
        .iter()
        .map(|network| {
            let listed = config.private_gate_config(network).unwrap().listed_sources;
            let holds = |n: u8| {
                let address = Multiaddr::from(std::net::Ipv4Addr::new(192, 0, 2, n));
                listed.listed(&address).is_some()
            };
            (holds(1), holds(2), listed.reserve())
        })
        .collect();
    assert_eq!(kept, [(true, false, 2), (false, true, 2)]);
}

#[test]
fn the_public_instance_and_a_network_without_peers_keep_the_whole_pool() {
    let private = private_peers("0b", MAX_PRIVATE_PEERS).join(",");
    let peer = format!("/ip4/192.0.2.1/tcp/1/p2p/{}", PEERS[0]);
    let config = parsed(&[
        "--private-network",
        "0a,0b",
        "--private-peer",
        &private,
        "--peer",
        &peer,
    ]);
    config.validate().unwrap();
    let networks = config.private_networks().unwrap();
    for gate in [
        parsed(&[]).gate_config().unwrap(),
        config.gate_config().unwrap(),
        config.private_gate_config(&networks[0]).unwrap(),
    ] {
        let mut ledger = ConnectionLedger::from_config(gate);
        assert_eq!(fill_with_strangers(&mut ledger, 8), (128, 16));
    }
}

#[test]
fn eight_prefixes_never_fill_the_slots_that_are_open_to_strangers() {
    // The smallest pool and the largest share that the node accepts. 59 places leave the
    // shares of a network as the flags give them.
    for (pool, share, addresses) in [("11", 1, 1), ("25", 1, 8), ("128", 13, 8)] {
        let peers = private_peers("0a", addresses).join(",");
        let share_text = share.to_string();
        let wide = if share == 1 { "8" } else { "32" };
        let mut ledger = private_ledger(&[
            "--private-network",
            "0a",
            "--private-peer",
            &peers,
            "--private-max-incoming-connections",
            "59",
            "--max-pending-incoming",
            pool,
            "--max-pending-per-prefix",
            &share_text,
            "--max-pending-per-ipv6-48",
            &share_text,
            "--max-pending-per-ipv6-32",
            wide,
        ]);
        let case = format!("pool {pool}, share {share}, {addresses} addresses");
        let (held, prefixes) = fill_with_strangers(&mut ledger, share);
        let reserve = 2 * u32::try_from(addresses).unwrap();
        assert_eq!(held, pool.parse::<u32>().unwrap() - reserve, "{case}");
        assert!(
            prefixes > 8,
            "{case}: {prefixes} prefixes fill the open slots"
        );
        for n in 0..2 * addresses {
            let host = u8::try_from(1 + n / 2).unwrap();
            let listed = Multiaddr::from(std::net::Ipv4Addr::new(192, 0, 2, host))
                .with(Protocol::Tcp(50_000));
            let id = ConnectionId::new_unchecked(10_000 + n);
            assert_eq!(ledger.admit_pending(id, &listed), Ok(()), "{case}");
        }
    }
}

#[test]
fn the_open_slots_of_a_private_network_take_sixteen_to_fourteen_addresses() {
    // Threat model 2.9: the open slots at the defaults, and the IPv4 addresses that fill
    // them at 8 handshakes each.
    for (listed, filled) in [(1, (126, 16)), (4, (120, 15)), (8, (112, 14))] {
        let peers = private_peers("0a", listed).join(",");
        let mut ledger = private_ledger(&["--private-network", "0a", "--private-peer", &peers]);
        let held = fill_with_strangers(&mut ledger, 8);
        assert_eq!(held, filled, "{listed} listed addresses");
    }
}
