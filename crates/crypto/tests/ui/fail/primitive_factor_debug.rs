// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto_primitives::factor::Factor;

fn main() {
    fn print(secret: &Factor) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
