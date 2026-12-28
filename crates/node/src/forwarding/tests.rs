// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of what a node decides about a path: each limit at its value and one above,
//! and the order of the checks. The clock stands still until a test moves it. The
//! numbers are written out here, not taken from the code under test.

mod admission;
mod daily;
mod ends;
mod links;
mod options;
mod target;

use std::time::Duration;

use libp2p::{Multiaddr, PeerId, identity::Keypair, swarm::ConnectionId};
use pigeon_net::forwarding::{ForwardingLimits, ForwardingSettings, PathNetwork};
use pigeon_proto::member_forwarding::{HopFrame, HopKind, InnerProtocol};

/// The peer number `number`.
fn peer(number: u16) -> PeerId {
    let mut seed = [7; 32];
    seed[..2].copy_from_slice(&number.to_be_bytes());
    let key = Keypair::ed25519_from_bytes(seed).expect("a key");
    key.public().to_peer_id()
}

fn connection(number: usize) -> ConnectionId {
    ConnectionId::new_unchecked(number)
}

fn frame(kind: HopKind, peer: PeerId) -> HopFrame {
    HopFrame {
        kind,
        inner: InnerProtocol::Blocks,
        peer: peer.to_bytes().try_into().expect("38 bytes"),
    }
}

/// An address in the IPv4 `/32` number `host`.
fn ipv4(host: u16) -> Multiaddr {
    let [high, low] = host.to_be_bytes();
    let address = format!("/ip4/203.1.{high}.{low}/tcp/4001");
    address.parse().expect("an address")
}

/// An address of the `site`-th `/48` of one `/32`, in its `subnet`-th `/56`.
fn ipv6(site: u16, subnet: u8) -> Multiaddr {
    let address = format!("/ip6/2a01:db8:{site:x}:{subnet:x}00::7/tcp/4001");
    address.parse().expect("an address")
}

/// The defaults of `network` with the change that a test makes. A connection
/// carries 4 bulk streams.
fn limits(network: PathNetwork, change: impl FnOnce(&mut ForwardingSettings)) -> ForwardingLimits {
    let mut settings = ForwardingSettings::of(network, 4);
    change(&mut settings);
    ForwardingLimits::new(settings, Duration::from_secs(5), 4).expect("good limits")
}
