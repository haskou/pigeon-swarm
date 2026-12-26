// SPDX-License-Identifier: AGPL-3.0-only
//! [`LinkingConfirmVerifier`] over the device key signature of `pigeon-crypto`.

use pigeon_crypto::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        IntroBlobNames, IntroQueueKey, LINKING_CONFIRM_DOMAIN, limits::SIGNATURE_BYTES,
        node_bound_confirm_fields,
    },
};

use crate::intro::ports::LinkingConfirmVerifier;

/// Checks the `XEdDSA` proof of a `ConfirmLinkingIntro` (ADR 0025 section
/// 2.8.3):
///
/// ```text
/// pigeon.linking-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
/// ```
///
/// for **this node's** peer id: a proof made for another node, queue, nonce or
/// list of names fails. The bytes are rebuilt from the values the node holds
/// (`pigeon_proto::mailbox_v1::node_bound_confirm_fields`), never parsed
/// from the request, and the names are canonical by type, so one confirm has
/// one encoding. The signature is checked by `pigeon-crypto`, which refuses a
/// scalar `s >= L`, so one confirm has one valid signature encoding as well.
pub struct CryptoLinkingConfirmVerifier {
    node_peer_id: Vec<u8>,
}

impl CryptoLinkingConfirmVerifier {
    /// A verifier for the node `node_peer_id`, the peer id its connections
    /// authenticate (never a value from a message).
    #[must_use]
    pub fn new(node_peer_id: &libp2p::PeerId) -> Self {
        Self {
            node_peer_id: node_peer_id.to_bytes(),
        }
    }
}

impl LinkingConfirmVerifier for CryptoLinkingConfirmVerifier {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        queue: &IntroQueueKey,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        let Ok(fields) = node_bound_confirm_fields(&self.node_peer_id, queue, nonce, names) else {
            return false;
        };
        DeviceAuthSignature::from_bytes(proof)
            .and_then(|signature| key.verify(LINKING_CONFIRM_DOMAIN, &fields, &signature))
            .is_ok()
    }
}
