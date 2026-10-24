// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn main() {
    fn encode(padded: &PaddedPlaintext) -> String {
        serde_json::to_string(padded).unwrap()
    }
    let _ = encode;
}
