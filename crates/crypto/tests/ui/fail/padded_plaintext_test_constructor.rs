// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

// The vector constructor exists under `cfg(test)` of the library only, so a
// dependent crate (this file included) cannot name it, with or without a feature.
fn main() {
    let _ = PaddedPlaintext::for_test_vector(&[1, 2, 3]);
}
