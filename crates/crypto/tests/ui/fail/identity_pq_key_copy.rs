// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity_pq::IdentityPqKey;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<IdentityPqKey>();
}
