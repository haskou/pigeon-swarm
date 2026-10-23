// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<HedgeKey>();
}
