// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::secret_payload::SecretPayload;

fn main() {
    fn encode(secret: &SecretPayload) -> String {
        serde_json::to_string(secret).unwrap()
    }
    let _ = encode;
}
