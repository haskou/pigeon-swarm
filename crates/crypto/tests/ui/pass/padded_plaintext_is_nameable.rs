// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `padded_plaintext_*` compile-fail cases: the type is
//! nameable with the same path, its public methods are callable, and the writer
//! takes it, so those cases cannot fail because of a typo in an import.
use pigeon_crypto::history::padded::PaddedPlaintext;
use pigeon_crypto::history::seal::seal_object;

fn main() {
    fn length(padded: &PaddedPlaintext) -> (usize, bool) {
        (padded.len(), padded.is_empty())
    }
    let _ = length;
    let _ = seal_object;
}
