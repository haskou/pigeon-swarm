// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::secret_payload::SecretPayload;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<SecretPayload>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(secret: SecretPayload) {
        let _ = secret.clone();
    }
    let _ = duplicate;
}
