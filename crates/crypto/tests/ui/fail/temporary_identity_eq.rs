// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity;

fn main() {
    fn same(a: &TemporaryIdentity, b: &TemporaryIdentity) -> bool {
        a == b
    }
    let _ = same;
}
