// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPrivateKey;

fn main() {
    fn print(secret: &IdentityPrivateKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
