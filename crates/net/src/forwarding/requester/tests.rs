// SPDX-License-Identifier: AGPL-3.0-only
//! The forms of a circuit address that name no forwarder, and what an address that is
//! left out takes from the ones after it.

use libp2p::identity::Keypair;

use super::{
    super::{ForwardingSettings, PathNetwork},
    *,
};

/// The addresses of `texts`, in which `T` is the target, `A` and `B` are two relays.
fn dials(texts: &[&str]) -> Vec<String> {
    let node = || Keypair::generate_ed25519().public().to_peer_id();
    let [target, own, a, b] = [(); 4].map(|()| node());
    let settings = ForwardingSettings::of(PathNetwork::Public, 4);
    let limits = ForwardingLimits::new(settings, Duration::from_secs(5), 4).expect("the defaults");
    let addresses: Vec<Multiaddr> = texts
        .iter()
        .map(|text| {
            let text = text.replace("/T", &format!("/{target}"));
            let text = text.replace("/A", &format!("/{a}"));
            let text = text.replace("/B", &format!("/{b}"));
            text.parse().expect("an address")
        })
        .collect();
    forwarders_named(&addresses, &target, &own, DialPolicy::Public, &limits)
        .iter()
        .map(|dial| {
            let dial = dial.to_string().replace(&a.to_string(), "A");
            dial.replace(&b.to_string(), "B")
        })
        .collect()
}

#[test]
fn an_address_through_two_relays_or_without_an_ip_address_names_no_forwarder() {
    for address in [
        "/ip4/9.9.9.9/tcp/1/p2p/A/p2p-circuit/p2p/B/p2p-circuit/p2p/T",
        "/ip4/9.9.9.9/tcp/1/p2p/A/p2p/B/p2p-circuit/p2p/T",
        "/ip4/9.9.9.9/tcp/1/p2p-circuit/p2p/B/p2p-circuit/p2p/T",
        "/p2p/B/p2p-circuit/p2p/T",
        "/ip4/9.9.9.9/tcp/1/p2p-circuit/p2p/T",
        "/ip4/9.9.9.9/tcp/1/p2p/B/p2p/T",
    ] {
        assert_eq!(dials(&[address]), [""; 0], "{address}");
    }
}

/// The transport dials the last address and port that it finds, so what stands behind
/// the first ones is never handed out.
#[test]
fn an_address_that_is_no_plain_tcp_or_quic_address_names_no_forwarder() {
    for address in [
        "/ip4/9.9.9.9/tcp/1/ip4/127.0.0.1/tcp/22",
        "/ip4/9.9.9.9/tcp/1/tcp/22",
        "/ip4/9.9.9.9/tcp/443/ws",
        "/ip4/9.9.9.9/udp/4001",
        "/ip4/9.9.9.9/udp/4001/quic",
        "/ip4/9.9.9.9/tcp/4001/quic-v1",
    ] {
        let circuit = format!("{address}/p2p/A/p2p-circuit/p2p/T");
        assert_eq!(dials(&[&circuit]), [""; 0], "{address}");
    }
    for address in ["/ip4/9.9.9.9/tcp/1", "/ip6/2a00:1450::7/udp/1/quic-v1"] {
        let circuit = format!("{address}/p2p/A/p2p-circuit/p2p/T");
        assert_eq!(dials(&[&circuit]), [format!("{address}/p2p/A")]);
    }
}

#[test]
fn a_translated_ipv4_address_is_in_the_group_of_the_ipv4_address() {
    let named = dials(&[
        "/ip4/9.9.9.9/tcp/1/p2p/A/p2p-circuit/p2p/T",
        "/ip6/64:ff9b::909:808/tcp/1/p2p/B/p2p-circuit/p2p/T",
    ]);
    assert_eq!(named, ["/ip4/9.9.9.9/tcp/1/p2p/A"]);
}

/// An address that is not dialed says nothing about its forwarder or its group.
#[test]
fn a_refused_address_leaves_its_forwarder_and_its_group_to_the_next_one() {
    let named = dials(&[
        "/ip4/9.9.9.9/tcp/0/p2p/A/p2p-circuit/p2p/T",
        "/ip4/9.9.1.1/tcp/1/p2p/A/p2p-circuit/p2p/T",
        // One group with the one before, so `B` still has its other address.
        "/ip4/9.9.2.2/tcp/1/p2p/B/p2p-circuit/p2p/T",
        "/ip4/8.8.8.8/tcp/1/p2p/B/p2p-circuit/p2p/T",
    ]);
    assert_eq!(
        named,
        ["/ip4/9.9.1.1/tcp/1/p2p/A", "/ip4/8.8.8.8/tcp/1/p2p/B"]
    );
}

/// The question looks at the form alone: an address of a home network has it too.
#[test]
fn a_circuit_address_names_a_forwarder_that_is_another_node_than_its_target() {
    let [target, relay] = [(); 2].map(|()| Keypair::generate_ed25519().public().to_peer_id());
    let asked = |through: PeerId, to: PeerId| {
        let circuit = format!("/ip4/10.0.0.1/tcp/1/p2p/{through}/p2p-circuit/p2p/{to}");
        names_a_forwarder(&circuit.parse().expect("an address"), &target)
    };
    assert!(asked(relay, target));
    assert!(!asked(target, target), "the target itself");
    assert!(!asked(relay, relay), "an address of another node");
}
