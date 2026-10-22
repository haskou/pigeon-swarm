// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPrivateKey;

fn main() {
    fn encode(secret: &IdentityPrivateKey) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
