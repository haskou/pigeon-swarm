// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::database_key::DatabaseKey;

fn main() {
    fn print(secret: &DatabaseKey) -> String {
        format!("{secret:?}")
    }
    let _ = print;
}
