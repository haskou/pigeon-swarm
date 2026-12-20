// SPDX-License-Identifier: AGPL-3.0-only
//! Builders shared by the tests of this module: an Identify message, a signed
//! record and the dial forms of an address.

use libp2p::{
    Multiaddr, PeerId, StreamProtocol,
    core::{PeerRecord, SignedEnvelope},
    identify::Info,
    identity::Keypair,
    multiaddr::Protocol,
};

/// `/ip4/<ip>/tcp/4001`, an address the public dial filter admits when `ip` is
/// public.
pub(super) fn tcp(ip: [u8; 4]) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4(ip.into()))
        .with(Protocol::Tcp(4001))
}

/// `tcp(ip)` in the dial form of `peer`.
pub(super) fn pinned(ip: [u8; 4], peer: PeerId) -> Multiaddr {
    tcp(ip).with(Protocol::P2p(peer))
}

/// A signed peer record of `signer` that lists one address.
pub(super) fn envelope_of(signer: &Keypair) -> SignedEnvelope {
    PeerRecord::new(signer, vec![tcp([203, 0, 114, 7])])
        .unwrap()
        .into_signed_envelope()
}

/// The Identify message of `sender` that carries `envelope`.
pub(super) fn info_of(sender: &Keypair, envelope: Option<SignedEnvelope>) -> Info {
    Info {
        public_key: sender.public(),
        protocol_version: "/pigeon/0".to_owned(),
        agent_version: "test".to_owned(),
        listen_addrs: vec![tcp([203, 0, 114, 7])],
        protocols: vec![StreamProtocol::new("/pigeon/test/1")],
        observed_addr: tcp([203, 0, 114, 7]),
        signed_peer_record: envelope,
    }
}
