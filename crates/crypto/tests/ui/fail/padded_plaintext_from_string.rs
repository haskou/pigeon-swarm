// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn main() {
    // `From<String>` does not exist.
    fn by_from(text: String) -> PaddedPlaintext {
        PaddedPlaintext::from(text)
    }
    // Nor does the `Into` that it would give.
    fn by_into(text: String) -> PaddedPlaintext {
        text.into()
    }
    let _ = (by_from, by_into);
}
