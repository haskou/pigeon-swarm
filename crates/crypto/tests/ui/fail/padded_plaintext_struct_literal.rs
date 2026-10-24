// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;
use zeroize::Zeroizing;

// ADR 0019 section 2.11 rule 1: the buffer is private, so no code outside the
// padding function can wrap bytes it did not pad.
fn build(bytes: Vec<u8>) -> PaddedPlaintext {
    PaddedPlaintext {
        bytes: Zeroizing::new(bytes),
    }
}

fn main() {
    let _ = build;
}
