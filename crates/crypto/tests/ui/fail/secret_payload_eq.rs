// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::secret_payload::SecretPayload;

fn main() {
    fn same(a: &SecretPayload, b: &SecretPayload) -> bool {
        a == b
    }
    let _ = same;
}
