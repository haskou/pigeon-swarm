// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::secret_payload::SecretPayload;

fn main() {
    fn build() -> SecretPayload {
        SecretPayload::default()
    }
    let _ = build;
}
