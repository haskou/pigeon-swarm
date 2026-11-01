// SPDX-License-Identifier: AGPL-3.0-only
//! An integration test that uses only the safe API.

#[test]
fn the_fingerprint_is_the_key_length() {
    assert_eq!(pigeon_crypto::fingerprint(), 33);
}
