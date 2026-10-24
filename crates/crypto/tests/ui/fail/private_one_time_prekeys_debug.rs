// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::prekeys::PrivateOneTimePrekeys;

fn main() {
    fn print(secret: &PrivateOneTimePrekeys) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
