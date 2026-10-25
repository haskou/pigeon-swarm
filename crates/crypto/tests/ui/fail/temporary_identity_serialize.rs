// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

fn main() {
    fn encode(secret: &TemporaryIdentity) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
