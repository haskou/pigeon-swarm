// SPDX-License-Identifier: AGPL-3.0-only
//! [`IntroConfirmVerifier`] over the device key signature of `pigeon-crypto`.

use pigeon_crypto::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        IntroBlobNames, IntroQueueKey, intro_confirm_signed_bytes, limits::SIGNATURE_BYTES,
    },
};

use crate::intro::ports::IntroConfirmVerifier;

/// Checks the `XEdDSA` proof of a `ConfirmIntro` (ADR 0021 section 2.7):
///
/// ```text
/// pigeon.intro-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
/// ```
///
/// for **this node's** peer id: a proof made for another node, queue, nonce or
/// list of names fails. The bytes are rebuilt from the values the node holds
/// (`pigeon_proto::mailbox_v1::intro_confirm_signed_bytes`, the builder
/// `pigeon_crypto::intro_confirm_proof::IntroConfirmProof` signs over), never
/// parsed from the request, and the names are canonical by type, so one confirm
/// has one encoding. The signature is checked by `pigeon-crypto`, which refuses
/// a scalar `s >= L`. The node cannot call `IntroConfirmProof::verify` itself:
/// it takes a typed account id that only `pigeon-crypto` can build from stored
/// bytes (holder SL-HOLD-PS162, D7).
pub struct CryptoIntroConfirmVerifier {
    node_peer_id: Vec<u8>,
}

impl CryptoIntroConfirmVerifier {
    /// A verifier for the node `node_peer_id`, the peer id its connections
    /// authenticate (never a value from a message).
    #[must_use]
    pub fn new(node_peer_id: &libp2p::PeerId) -> Self {
        Self {
            node_peer_id: node_peer_id.to_bytes(),
        }
    }
}

impl IntroConfirmVerifier for CryptoIntroConfirmVerifier {
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        queue: &IntroQueueKey,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        let Ok(signed) = intro_confirm_signed_bytes(&self.node_peer_id, queue, nonce, names) else {
            return false;
        };
        DeviceAuthSignature::from_bytes(proof)
            .and_then(|signature| key.verify(&signed, &signature))
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use libp2p::PeerId;
    use pigeon_crypto::{
        account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
        identity::IdentityPublicKey, intro_confirm_proof::IntroConfirmProof,
        intro_queue_key::intro_queue_key,
    };
    use pigeon_proto::mailbox_v1::IntroBlobName;

    use super::*;

    struct Signed {
        key: DeviceAuthKey,
        account: AccountId,
        device: DeviceId,
        nonce: ChallengeNonce,
        names: IntroBlobNames,
    }

    impl Signed {
        fn new() -> Self {
            let key = DeviceAuthKey::generate_for_tests().unwrap();
            let identity =
                IdentityPublicKey::from_serialized(&key.public_key().unwrap().serialize()).unwrap();
            Self {
                key,
                account: AccountId::of(&identity),
                device: DeviceId::new(3).unwrap(),
                nonce: ChallengeNonce::new([0x2a; 32]),
                names: IntroBlobNames::new(vec![
                    IntroBlobName::new([0x11; 32]),
                    IntroBlobName::new([0x4e; 32]),
                ])
                .unwrap(),
            }
        }

        /// The proof the device makes with the signer of `pigeon-crypto`.
        fn proof_for(&self, node: &PeerId) -> [u8; SIGNATURE_BYTES] {
            *IntroConfirmProof::sign(
                &self.key,
                &node.to_bytes(),
                &self.account,
                self.device,
                &self.nonce,
                &self.names,
            )
            .unwrap()
            .as_bytes()
        }

        fn queue(&self) -> IntroQueueKey {
            intro_queue_key(self.account.as_bytes(), self.device.get())
        }

        fn verifies_at(&self, verifier: &CryptoIntroConfirmVerifier, proof: &[u8; 64]) -> bool {
            verifier.verifies(
                &self.key.public_key().unwrap(),
                &self.queue(),
                &self.nonce,
                &self.names,
                proof,
            )
        }
    }

    #[test]
    fn a_proof_made_by_intro_confirm_proof_sign_verifies_at_the_node_and_one_for_another_node_peer_id_does_not()
     {
        let signed = Signed::new();
        let node = PeerId::random();
        let verifier = CryptoIntroConfirmVerifier::new(&node);
        assert!(signed.verifies_at(&verifier, &signed.proof_for(&node)));
        assert!(!signed.verifies_at(&verifier, &signed.proof_for(&PeerId::random())));
    }

    #[test]
    fn a_proof_for_another_queue_nonce_name_list_or_key_does_not_verify() {
        let signed = Signed::new();
        let node = PeerId::random();
        let verifier = CryptoIntroConfirmVerifier::new(&node);
        let proof = signed.proof_for(&node);
        let key = signed.key.public_key().unwrap();
        let other_queue = intro_queue_key(signed.account.as_bytes(), 4);
        let other_nonce = ChallengeNonce::new([0x2b; 32]);
        let fewer_names = IntroBlobNames::new(vec![IntroBlobName::new([0x11; 32])]).unwrap();
        let other_key = DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        let queue = signed.queue();
        assert!(!verifier.verifies(&key, &other_queue, &signed.nonce, &signed.names, &proof));
        assert!(!verifier.verifies(&key, &queue, &other_nonce, &signed.names, &proof));
        assert!(!verifier.verifies(&key, &queue, &signed.nonce, &fewer_names, &proof));
        assert!(!verifier.verifies(&other_key, &queue, &signed.nonce, &signed.names, &proof));
        let mut flipped = proof;
        flipped[0] ^= 1;
        assert!(!signed.verifies_at(&verifier, &flipped));
    }
}
