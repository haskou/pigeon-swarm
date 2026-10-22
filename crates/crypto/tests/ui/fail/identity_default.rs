// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPrivateKey;

fn main() {
    fn build() -> IdentityPrivateKey {
        IdentityPrivateKey::default()
    }
    let _ = build;
}
