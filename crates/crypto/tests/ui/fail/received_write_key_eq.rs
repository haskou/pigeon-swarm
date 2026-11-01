// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::received_write_key::ReceivedWriteKey;

fn main() {
    fn same(a: &ReceivedWriteKey, b: &ReceivedWriteKey) -> bool {
        a == b
    }
    let _ = same;
}
