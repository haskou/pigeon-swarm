// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::ReceivedWriteGrant;

fn main() {
    fn same(a: &ReceivedWriteGrant, b: &ReceivedWriteGrant) -> bool {
        a == b
    }
    let _ = same;
}
