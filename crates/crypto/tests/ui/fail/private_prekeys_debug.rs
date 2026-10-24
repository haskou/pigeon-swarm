// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::prekeys::PrivatePrekeys;

fn main() {
    fn print(secret: &PrivatePrekeys) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
