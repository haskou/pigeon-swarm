// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_pq::IdentityPqKey;

fn main() {
    fn encode(secret: &IdentityPqKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
