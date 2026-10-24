// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn assert_clone<T: Clone>() {}

fn main() {
    // By value: `Clone` is not implemented.
    assert_clone::<PaddedPlaintext>();
    // By method call on an owned value: no `clone` method.
    fn duplicate(padded: PaddedPlaintext) {
        let _ = padded.clone();
    }
    let _ = duplicate;
}
