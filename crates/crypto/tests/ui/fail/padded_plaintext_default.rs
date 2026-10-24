// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::history::padded::PaddedPlaintext;

fn main() {
    fn build() -> PaddedPlaintext {
        PaddedPlaintext::default()
    }
    let _ = build;
}
