// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::factor::Factor;

fn main() {
    fn same(a: &Factor, b: &Factor) -> bool {
        a == b
    }
    let _ = same;
}
