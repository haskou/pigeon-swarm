// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_pq::IdentityPqKey;

fn main() {
    fn same(a: &IdentityPqKey, b: &IdentityPqKey) -> bool {
        a == b
    }
    let _ = same;
}
