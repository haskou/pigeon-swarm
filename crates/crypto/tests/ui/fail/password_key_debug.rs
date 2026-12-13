// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto_primitives::password::PwKey;

fn main() {
    fn print(secret: &PwKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
