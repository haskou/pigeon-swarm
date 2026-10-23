// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::RootKey;

fn main() {
    fn print(secret: &RootKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
