// SPDX-License-Identifier: AGPL-3.0-only
//! [`IntroReadVerifier`] over the intro read proof of `pigeon-crypto`.

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, intro_read_proof::IntroReadProof,
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::limits::{ACCOUNT_ID_BYTES, SIGNATURE_BYTES},
};

use crate::intro::ports::IntroReadVerifier;

/// Checks the `XEdDSA` proof of a `ReadIntro` (ADR 0021 section 2.7):
///
/// ```text
/// pigeon.intro-read.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)
/// ```
///
/// under the device authentication key the service names, for **this node's**
/// peer id: a proof made for another node, account, device or nonce fails.
///
/// The account is the 32 raw bytes of the request, passed to
/// [`IntroReadProof::verify_for_account_bytes`]: a temporary linking account has
/// no stored `IdentityDoc`, so there is no typed account to look up, and none is
/// needed. The service derives the queue key from the same bytes and takes the
/// verification key from its own record (the linking binding or the custodian
/// lookup), never from the request or the proof, so a proof is only ever
/// checked against the key of the queue that the bytes name. Whether the
/// account exists is the service's check, which comes first and fails closed.
pub struct CryptoIntroReadVerifier {
    node_peer_id: Vec<u8>,
}

impl CryptoIntroReadVerifier {
    /// A verifier for the node `node_peer_id`, the peer id its connections
    /// authenticate (never a value from a message).
    #[must_use]
    pub fn new(node_peer_id: &libp2p::PeerId) -> Self {
        Self {
            node_peer_id: node_peer_id.to_bytes(),
        }
    }
}

impl IntroReadVerifier for CryptoIntroReadVerifier {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
        nonce: &ChallengeNonce,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        let Ok(device_id) = DeviceId::new(device_id) else {
            return false;
        };
        IntroReadProof::from_bytes(proof)
            .and_then(|proof| {
                proof.verify_for_account_bytes(
                    key,
                    &self.node_peer_id,
                    account_id,
                    device_id,
                    nonce,
                )
            })
            .is_ok()
    }
}
