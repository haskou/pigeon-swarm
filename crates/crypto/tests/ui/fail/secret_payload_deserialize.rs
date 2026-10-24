// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::secret_payload::SecretPayload;

fn main() {
    fn decode(text: &str) -> SecretPayload {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
