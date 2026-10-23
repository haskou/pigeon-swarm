// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

fn main() {
    fn same(a: &PendingSeed, b: &PendingSeed) -> bool {
        a == b
    }
    let _ = same;
}
