// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::password::Password;

fn main() {
    fn print(secret: &Password) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
