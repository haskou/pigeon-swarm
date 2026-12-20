// SPDX-License-Identifier: AGPL-3.0-only
//! Who may write the cache (ADR 0010 O4, outbound only): a dial this node made,
//! pinned to the `PeerId` that authenticated, with a verified proof and a
//! signed peer record of that peer, at an address the filter admits. A cached
//! entry is a dial hint only, and no invitation token byte reaches the file.

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_net::dial_filter::DialPolicy;
use pigeon_proto::invitation::Invitation;

use super::{
    NOW_MS, PeerCache, PeerCacheCap, VerifiedOutbound, cache_of, dial_address, dialer, entry,
    listener, new_peer, only_entry, peers_of, record, success_at, tcp_address,
};
use crate::{identity::test_keypair, node_proof::ConnectionClass};

const PUBLIC_IP: [u8; 4] = [40, 1, 0, 1];

fn empty_cache() -> PeerCache {
    PeerCache::empty(PeerCacheCap::default(), DialPolicy::Public)
}

#[test]
fn an_outbound_verified_success_writes_one_entry() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let mut cache = empty_cache();
    cache.record_success(success_at(&keypair, PUBLIC_IP), NOW_MS);
    assert_eq!(peers_of(&cache), vec![peer]);
    let written = only_entry(&cache);
    assert_eq!(written.addresses, vec![dial_address(PUBLIC_IP, peer)]);
    assert_eq!(written.last_success_ms, NOW_MS);
    assert_eq!(written.failed_dials, 0);
}

#[test]
fn an_inbound_connection_never_writes() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    for class in [ConnectionClass::Node, ConnectionClass::Client] {
        let inbound = VerifiedOutbound::new(
            &listener(tcp_address(PUBLIC_IP)),
            peer,
            class,
            &record(&keypair, vec![tcp_address(PUBLIC_IP)]),
            DialPolicy::Public,
        );
        assert!(inbound.is_none(), "{class:?}");
    }
}

#[test]
fn an_inbound_connection_never_refreshes_a_cached_entry() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let cache = cache_of(
        vec![entry(peer, PUBLIC_IP, NOW_MS - 1_000, 3)],
        DialPolicy::Public,
    );
    let inbound = VerifiedOutbound::new(
        &listener(dial_address(PUBLIC_IP, peer)),
        peer,
        ConnectionClass::Node,
        &record(&keypair, vec![]),
        DialPolicy::Public,
    );
    assert!(inbound.is_none());
    assert_eq!(only_entry(&cache).last_success_ms, NOW_MS - 1_000);
    assert_eq!(only_entry(&cache).failed_dials, 3);
}

#[test]
fn a_connection_without_a_verified_proof_never_writes() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    for class in [
        ConnectionClass::Undecided,
        ConnectionClass::NodePending,
        ConnectionClass::Client,
        ConnectionClass::Closed,
    ] {
        let unproven = VerifiedOutbound::new(
            &dialer(dial_address(PUBLIC_IP, peer)),
            peer,
            class,
            &record(&keypair, vec![]),
            DialPolicy::Public,
        );
        assert!(unproven.is_none(), "{class:?}");
    }
}

#[test]
fn a_dial_without_a_peer_pin_never_writes() {
    let keypair = test_keypair();
    let unpinned = VerifiedOutbound::new(
        &dialer(tcp_address(PUBLIC_IP)),
        keypair.public().to_peer_id(),
        ConnectionClass::Node,
        &record(&keypair, vec![]),
        DialPolicy::Public,
    );
    assert!(unpinned.is_none());
}

#[test]
fn a_dial_pinned_to_another_peer_never_writes() {
    let keypair = test_keypair();
    let pinned = new_peer();
    let mismatch = VerifiedOutbound::new(
        &dialer(dial_address(PUBLIC_IP, pinned)),
        keypair.public().to_peer_id(),
        ConnectionClass::Node,
        &record(&keypair, vec![]),
        DialPolicy::Public,
    );
    assert!(mismatch.is_none());
}

#[test]
fn a_record_signed_by_another_peer_never_writes() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let foreign = VerifiedOutbound::new(
        &dialer(dial_address(PUBLIC_IP, peer)),
        peer,
        ConnectionClass::Node,
        &record(&test_keypair(), vec![]),
        DialPolicy::Public,
    );
    assert!(foreign.is_none());
}

#[test]
fn a_dial_address_the_filter_refuses_never_writes() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    for ip in [[127, 0, 0, 1], [10, 0, 0, 1], [192, 0, 2, 1]] {
        let refused = VerifiedOutbound::new(
            &dialer(dial_address(ip, peer)),
            peer,
            ConnectionClass::Node,
            &record(&keypair, vec![]),
            DialPolicy::Public,
        );
        assert!(refused.is_none(), "{ip:?}");
    }
}

#[test]
fn the_override_admits_an_internal_dial_address_but_never_loopback() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let internal = |ip: [u8; 4]| {
        VerifiedOutbound::new(
            &dialer(dial_address(ip, peer)),
            peer,
            ConnectionClass::Node,
            &record(&keypair, vec![]),
            DialPolicy::PublicPlusInternal,
        )
    };
    assert!(internal([172, 18, 0, 2]).is_some());
    assert!(internal([127, 0, 0, 1]).is_none());
}

#[test]
fn record_addresses_join_the_entry_only_when_shape_and_filter_admit_them() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let quic: Multiaddr = "/ip4/40.1.0.2/udp/4001/quic-v1".parse().unwrap();
    let listed = vec![
        tcp_address([40, 1, 0, 3]),
        quic.clone(),
        tcp_address([127, 0, 0, 1]),
        tcp_address([10, 0, 0, 1]),
        "/dns4/example.org/tcp/4001".parse().unwrap(),
        "/ip4/40.1.0.4/tcp/4001/ws".parse().unwrap(),
    ];
    let success = VerifiedOutbound::new(
        &dialer(dial_address(PUBLIC_IP, peer)),
        peer,
        ConnectionClass::Node,
        &record(&keypair, listed),
        DialPolicy::Public,
    )
    .unwrap();
    let mut cache = empty_cache();
    cache.record_success(success, NOW_MS);
    let mut stored: Vec<Vec<u8>> = only_entry(&cache)
        .addresses
        .iter()
        .map(Multiaddr::to_vec)
        .collect();
    stored.sort();
    let mut expected: Vec<Vec<u8>> = [
        dial_address(PUBLIC_IP, peer),
        tcp_address([40, 1, 0, 3]).with(Protocol::P2p(peer)),
        quic.with(Protocol::P2p(peer)),
    ]
    .iter()
    .map(Multiaddr::to_vec)
    .collect();
    expected.sort();
    assert_eq!(stored, expected);
}

#[test]
fn an_entry_keeps_at_most_eight_addresses_and_always_the_dial_address() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let listed: Vec<Multiaddr> = (10..=20)
        .map(|host| tcp_address([40, 1, 0, host]))
        .collect();
    let success = VerifiedOutbound::new(
        &dialer(dial_address(PUBLIC_IP, peer)),
        peer,
        ConnectionClass::Node,
        &record(&keypair, listed),
        DialPolicy::Public,
    )
    .unwrap();
    let mut cache = empty_cache();
    cache.record_success(success, NOW_MS);
    let addresses = &only_entry(&cache).addresses;
    assert_eq!(addresses.len(), 8);
    assert!(addresses.contains(&dial_address(PUBLIC_IP, peer)));
}

#[test]
fn a_success_refreshes_the_entry_and_resets_its_failures() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let mut cache = cache_of(
        vec![entry(peer, PUBLIC_IP, NOW_MS - 1_000, 7)],
        DialPolicy::Public,
    );
    cache.record_success(success_at(&keypair, PUBLIC_IP), NOW_MS);
    assert_eq!(cache.entries().len(), 1);
    assert_eq!(only_entry(&cache).last_success_ms, NOW_MS);
    assert_eq!(only_entry(&cache).failed_dials, 0);
}

// --- a cached entry is a dial hint only -------------------------------------------------

#[test]
fn every_dial_of_a_cached_entry_is_pinned_to_its_peer_id() {
    let entries: Vec<_> = (1..=5)
        .map(|host| entry(new_peer(), [40 + host, 1, 0, 1], NOW_MS, 0))
        .collect();
    let peers: Vec<_> = entries.iter().map(|entry| entry.peer_id).collect();
    let cache = cache_of(entries, DialPolicy::Public);
    let plan = cache.dial_plan(NOW_MS);
    assert_eq!(plan.len(), 5);
    for address in plan {
        let Some(Protocol::P2p(pinned)) = address.iter().last() else {
            panic!("{address} has no /p2p pin");
        };
        assert!(peers.contains(&pinned), "{address}");
    }
}

#[test]
fn an_edited_entry_with_another_peer_id_is_never_counted() {
    // The file names `edited` at the address where `real` listens. The dial
    // is pinned to `edited`; the handshake authenticates `real`.
    let real = test_keypair();
    let edited = new_peer();
    let mut cache = cache_of(
        vec![entry(edited, PUBLIC_IP, NOW_MS - 1_000, 0)],
        DialPolicy::Public,
    );
    let plan = cache.dial_plan(NOW_MS);
    assert_eq!(plan, vec![dial_address(PUBLIC_IP, edited)]);
    let answered = VerifiedOutbound::new(
        &dialer(plan[0].clone()),
        real.public().to_peer_id(),
        ConnectionClass::Node,
        &record(&real, vec![]),
        DialPolicy::Public,
    );
    assert!(answered.is_none());
    cache.record_failed_round(&[edited], false);
    assert_eq!(peers_of(&cache), vec![edited]);
    assert_eq!(only_entry(&cache).last_success_ms, NOW_MS - 1_000);
}

#[test]
fn an_address_the_filter_refuses_is_skipped_at_dial() {
    let (private, public) = (new_peer(), new_peer());
    let cache = cache_of(
        vec![
            entry(private, [10, 0, 0, 1], NOW_MS, 0),
            entry(public, PUBLIC_IP, NOW_MS, 0),
        ],
        DialPolicy::Public,
    );
    assert_eq!(
        cache.dial_plan(NOW_MS),
        vec![dial_address(PUBLIC_IP, public)]
    );
}

// --- no token byte reaches the cache ------------------------------------------------------

#[test]
fn no_invitation_token_byte_reaches_the_cache_file() {
    let keypair = test_keypair();
    let peer = keypair.public().to_peer_id();
    let token: [u8; 32] = std::array::from_fn(|index| 0xa0 ^ u8::try_from(index).unwrap());
    let address = dial_address(PUBLIC_IP, peer);
    let mut payload = vec![0x01];
    payload.extend_from_slice(&(NOW_MS + 86_400_000).to_be_bytes());
    payload.push(0x01);
    payload.extend_from_slice(&token);
    payload.extend_from_slice(&[0, 1, u8::try_from(address.len()).unwrap()]);
    payload.extend_from_slice(&address.to_vec());
    let text = format!(
        "PIGEON://INVITE/{}",
        pigeon_proto::crockford::encode(&payload).as_str()
    );
    let invitation = Invitation::parse(text.as_bytes(), NOW_MS).unwrap();
    let entries = invitation.into_entries();
    assert_eq!(entries.len(), 1);
    let dialled = Multiaddr::try_from(entries[0].as_ref().to_vec()).unwrap();
    let success = VerifiedOutbound::new(
        &dialer(dialled),
        peer,
        ConnectionClass::Node,
        &record(&keypair, vec![]),
        DialPolicy::Public,
    )
    .unwrap();
    let mut cache = empty_cache();
    cache.record_success(success, NOW_MS);
    let file = cache.encode();
    assert_eq!(cache.entries().len(), 1);
    assert!(
        !file
            .windows(8)
            .any(|window| token.windows(8).any(|part| part == window))
    );
}

/// Fails to build when `$type` implements `$trait` (the technique of
/// `static_assertions::assert_not_impl_any`).
macro_rules! assert_not_impl {
    ($type:ty, $trait:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn probe() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::probe;
        };
    };
}

assert_not_impl!(Invitation, serde::Serialize);
assert_not_impl!(VerifiedOutbound, Clone);
