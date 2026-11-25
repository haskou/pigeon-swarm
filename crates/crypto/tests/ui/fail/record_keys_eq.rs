// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::record_tag::RecordKeys;

fn main() {
    fn same(a: &RecordKeys, b: &RecordKeys) -> bool {
        a == b
    }
    let _ = same;
}
