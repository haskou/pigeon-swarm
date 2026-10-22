// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::identity::IdentityPrivateKey;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<IdentityPrivateKey>();
}
