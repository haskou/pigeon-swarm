// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn main() {
    // `From<&[u8]>` does not exist.
    fn by_from(bytes: &[u8]) -> PaddedPlaintext {
        PaddedPlaintext::from(bytes)
    }
    // Nor does the `Into` that it would give.
    fn by_into(bytes: &[u8]) -> PaddedPlaintext {
        bytes.into()
    }
    let _ = (by_from, by_into);
}
