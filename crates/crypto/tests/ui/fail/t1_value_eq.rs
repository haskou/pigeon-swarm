// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn main() {
    fn same(a: &T1Value, b: &T1Value) -> bool {
        a == b
    }
    let _ = same;
}
