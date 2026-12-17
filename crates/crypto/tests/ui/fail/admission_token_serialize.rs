// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::admission_token::AdmissionToken;

fn main() {
    fn encode(secret: &AdmissionToken) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
