// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

fn main() {
    fn print(secret: &Seed) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
