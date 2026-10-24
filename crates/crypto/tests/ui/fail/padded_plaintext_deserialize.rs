// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn main() {
    fn decode(text: &str) -> PaddedPlaintext {
        serde_json::from_str(text).unwrap()
    }
    let _ = decode;
}
