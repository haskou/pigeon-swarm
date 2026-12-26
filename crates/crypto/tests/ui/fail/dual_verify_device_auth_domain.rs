// SPDX-License-Identifier: AGPL-3.0-only
// A dual signature is checked under no domain of the device key (E0308).
use pigeon_crypto::dual_signature::{DualSignature, dual_verify};
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;

fn main() {
    fn verify(key: &IdentityPublicKey, key_pq: &IdentityPqPublicKey, signature: &DualSignature) {
        let _ = dual_verify(
            key,
            key_pq,
            None,
            SESSION_BINDING_DOMAIN,
            b"fields",
            signature,
        );
    }
    let _ = verify;
}
