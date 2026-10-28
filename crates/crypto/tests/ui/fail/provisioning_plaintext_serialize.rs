// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::session::linking::plaintext::ProvisioningPlaintext;

fn main() {
    fn encode(secret: &ProvisioningPlaintext) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
