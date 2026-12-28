// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of member forwarding on streams (ADR 0040): the values, the
//! hops, the joiner, the inner channel, what a requester keeps, and the way to a
//! target through its forwarders.
//!
//! No test waits: the clock is paused and jumps to the next timer when nothing
//! else can go on. The handshakes are the real ones.

mod hello;
mod hop;
mod inner;
mod join;
mod limits;
mod path;
mod pipe;
mod requester;

use std::time::Duration;

use libp2p::{PeerId, identity::Keypair};
use pigeon_proto::member_forwarding::PATH_PROOF_BYTES;

use super::{
    ForwardingLimits, ForwardingLimitsError, ForwardingSettings, InnerEnd, PathJudge, PathNetwork,
};

/// The handshake timeout of a node by default.
const HANDSHAKE: Duration = Duration::from_secs(5);

/// The bulk streams of a connection by default.
const STREAMS: u32 = 4;

/// The proofs of the two ends. This crate checks none: the judge does.
const REQUESTER_PROOF: [u8; PATH_PROOF_BYTES] = [1, 0x11, 0, 0, 0, 0, 0, 0, 0];
const TARGET_PROOF: [u8; PATH_PROOF_BYTES] = [1, 0x22, 0, 0, 0, 0, 0, 0, 0];

fn key(seed: u8) -> Keypair {
    Keypair::ed25519_from_bytes([seed; 32]).expect("a key")
}

fn peer(seed: u8) -> PeerId {
    key(seed).public().to_peer_id()
}

/// The bytes of a `PeerId` as a hop frame has them.
fn peer_bytes(peer: &PeerId) -> [u8; 38] {
    peer.to_bytes().try_into().expect("38 bytes")
}

/// The checked defaults, with changes.
fn limits(change: impl FnOnce(&mut ForwardingSettings)) -> ForwardingLimits {
    checked(PathNetwork::Public, change).expect("values in their ranges")
}

fn checked(
    network: PathNetwork,
    change: impl FnOnce(&mut ForwardingSettings),
) -> Result<ForwardingLimits, ForwardingLimitsError> {
    let mut settings = ForwardingSettings::of(network, STREAMS);
    change(&mut settings);
    ForwardingLimits::new(settings, HANDSHAKE, STREAMS)
}

/// An end with the key of `seed`.
fn end(seed: u8, proof: Option<[u8; PATH_PROOF_BYTES]>) -> InnerEnd {
    InnerEnd::new(&key(seed), proof, HANDSHAKE).expect("a certificate")
}

/// A judge that takes one peer, or nobody.
#[derive(Debug, Clone)]
struct Takes {
    key: bool,
    peer: Option<PeerId>,
    proof: Option<[u8; PATH_PROOF_BYTES]>,
}

impl Takes {
    /// Takes `peer` with this proof.
    const fn only(peer: PeerId, proof: Option<[u8; PATH_PROOF_BYTES]>) -> Self {
        Self {
            key: true,
            peer: Some(peer),
            proof,
        }
    }

    /// Its gate denies everybody.
    const fn nobody() -> Self {
        Self {
            key: true,
            peer: None,
            proof: None,
        }
    }

    /// No key is good enough for it.
    const fn no_key(self) -> Self {
        Self { key: false, ..self }
    }
}

impl PathJudge for Takes {
    fn admits_key(&self, _: &PeerId) -> bool {
        self.key
    }

    fn admits(&self, proven: &PeerId, proof: Option<&[u8; PATH_PROOF_BYTES]>) -> bool {
        self.peer.as_ref() == Some(proven) && self.proof.as_ref() == proof
    }
}
