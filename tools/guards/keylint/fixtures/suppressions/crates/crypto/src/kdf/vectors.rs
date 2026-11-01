// SPDX-License-Identifier: AGPL-3.0-only
//! A test that names the banned type, compiled only into the library test unit.

use super::derivation::Hasher;

#[test]
#[expect(
    clippy::disallowed_types,
    reason = "test inside the kdf module: builds the hasher with the vector's data"
)]
fn rfc9106_argon2id_vector_with_own_buffer() {
    let hasher = Hasher(1);
    assert_eq!(hasher.0, 1);
}
