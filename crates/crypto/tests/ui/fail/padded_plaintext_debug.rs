// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn main() {
    fn print(padded: &PaddedPlaintext) -> String {
        format!("{padded:?}")
    }
    let _ = print;
}
