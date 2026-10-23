// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::Unlocked;

fn main() {
    fn print(secret: &Unlocked) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
