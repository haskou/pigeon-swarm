// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::secret_payload::SecretPayload;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<SecretPayload>();
}
