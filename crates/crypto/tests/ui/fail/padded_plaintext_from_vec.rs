// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn main() {
    // `From<Vec<u8>>` does not exist.
    fn by_from(bytes: Vec<u8>) -> PaddedPlaintext {
        PaddedPlaintext::from(bytes)
    }
    // Nor does the `Into` that it would give.
    fn by_into(bytes: Vec<u8>) -> PaddedPlaintext {
        bytes.into()
    }
    let _ = (by_from, by_into);
}
