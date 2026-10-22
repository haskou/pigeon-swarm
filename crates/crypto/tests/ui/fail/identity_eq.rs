// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPrivateKey;

fn main() {
    fn same(a: &IdentityPrivateKey, b: &IdentityPrivateKey) -> bool {
        a == b
    }
    let _ = same;
}
