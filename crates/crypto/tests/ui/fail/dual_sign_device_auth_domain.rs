// SPDX-License-Identifier: AGPL-3.0-only
// The identity keys sign under no domain of the device key (E0308).
use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;

fn main() {
    fn sign(identity: &IdentityPrivateKey, identity_pq: &IdentityPqKey) {
        let _ = dual_sign(identity, identity_pq, SESSION_BINDING_DOMAIN, b"fields");
    }
    let _ = sign;
}
