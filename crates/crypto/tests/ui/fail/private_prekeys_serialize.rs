// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::prekeys::PrivatePrekeys;

fn main() {
    fn encode(secret: &PrivatePrekeys) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
