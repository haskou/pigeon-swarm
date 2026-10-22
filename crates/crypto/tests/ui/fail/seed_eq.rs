// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::seed::Seed;

fn main() {
    fn same(a: &Seed, b: &Seed) -> bool {
        a == b
    }
    let _ = same;
}
