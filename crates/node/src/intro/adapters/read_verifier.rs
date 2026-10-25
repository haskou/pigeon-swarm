// SPDX-License-Identifier: AGPL-3.0-only
//! [`IntroReadVerifier`] over the intro read proof of `pigeon-crypto`.

use std::sync::Arc;

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, intro_read_proof::IntroReadProof,
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::limits::{ACCOUNT_ID_BYTES, SIGNATURE_BYTES},
};

use crate::{intro::ports::IntroReadVerifier, records::device_list::AccountKeyLookup};

/// Checks the `XEdDSA` proof of a `ReadIntro` (ADR 0021 section 2.7):
///
/// ```text
/// pigeon.intro-read.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || u8 device_id || nonce (32)
/// ```
///
/// under the device authentication key the service names, for **this node's**
/// peer id: a proof made for another node, account, device or nonce fails.
///
/// The typed account id that `pigeon-crypto` takes (`AccountId` has no
/// constructor from raw bytes, on purpose) comes from the stored `IdentityDoc`
/// of the account, through [`AccountKeyLookup`]. So an account with no stored
/// `IdentityDoc` (a temporary linking account, which has none) is not verified
/// and its read is refused: the check fails closed.
pub struct CryptoIntroReadVerifier {
    node_peer_id: Vec<u8>,
    accounts: Arc<dyn AccountKeyLookup>,
}

impl CryptoIntroReadVerifier {
    /// A verifier for the node `node_peer_id`, the peer id its connections
    /// authenticate (never a value from a message).
    #[must_use]
    pub fn new(node_peer_id: &libp2p::PeerId, accounts: Arc<dyn AccountKeyLookup>) -> Self {
        Self {
            node_peer_id: node_peer_id.to_bytes(),
            accounts,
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
        let keys = match self.accounts.account_keys(account_id) {
            Ok(Some(keys)) => keys,
            Ok(None) => return false,
            Err(error) => {
                tracing::error!(%error, "the account lookup of an intro read failed; denying");
                return false;
            }
        };
        IntroReadProof::from_bytes(proof)
            .and_then(|proof| {
                proof.verify(key, &self.node_peer_id, keys.account_id(), device_id, nonce)
            })
            .is_ok()
    }
}
