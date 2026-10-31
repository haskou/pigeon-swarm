// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::RawOutput;

fn main() {
    fn same(a: &RawOutput, b: &RawOutput) -> bool {
        a == b
    }
    let _ = same;
}
