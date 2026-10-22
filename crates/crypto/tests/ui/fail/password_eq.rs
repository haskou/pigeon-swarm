// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::password::Password;

fn main() {
    fn same(a: &Password, b: &Password) -> bool {
        a == b
    }
    let _ = same;
}
