// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::Unlocked;

fn main() {
    fn same(a: &Unlocked, b: &Unlocked) -> bool {
        a == b
    }
    let _ = same;
}
