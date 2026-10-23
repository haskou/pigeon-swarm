// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::RootKey;

fn main() {
    fn same(a: &RootKey, b: &RootKey) -> bool {
        a == b
    }
    let _ = same;
}
