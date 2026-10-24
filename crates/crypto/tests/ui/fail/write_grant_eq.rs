// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::write_grant::WriteGrant;

fn main() {
    fn same(a: &WriteGrant, b: &WriteGrant) -> bool {
        a == b
    }
    let _ = same;
}
