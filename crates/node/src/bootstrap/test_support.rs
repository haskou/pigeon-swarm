// SPDX-License-Identifier: AGPL-3.0-only
//! Builders shared by the tests of this module: an Identify message, a signed
//! record.

use libp2p::{
    StreamProtocol,
    core::{PeerRecord, SignedEnvelope},
    identify::Info,
    identity::Keypair,
};

use crate::peer_cache::test_builders::tcp_address;

/// A signed peer record of `signer` that lists one address.
pub(super) fn envelope_of(signer: &Keypair) -> SignedEnvelope {
    PeerRecord::new(signer, vec![tcp_address([203, 0, 114, 7])])
        .unwrap()
        .into_signed_envelope()
}

/// The Identify message of `sender` that carries `envelope`.
pub(super) fn info_of(sender: &Keypair, envelope: Option<SignedEnvelope>) -> Info {
    Info {
        public_key: sender.public(),
        protocol_version: "/pigeon/0".to_owned(),
        agent_version: "test".to_owned(),
        listen_addrs: vec![tcp_address([203, 0, 114, 7])],
        protocols: vec![StreamProtocol::new("/pigeon/test/1")],
        observed_addr: tcp_address([203, 0, 114, 7]),
        signed_peer_record: envelope,
    }
}
