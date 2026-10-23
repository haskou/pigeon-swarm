// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::database_key::DatabaseKey;

fn main() {
    fn build() -> DatabaseKey {
        DatabaseKey::default()
    }
    let _ = build;
}
