// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::prekeys::PrivateOneTimePrekeys;

fn main() {
    fn encode(secret: &PrivateOneTimePrekeys) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
