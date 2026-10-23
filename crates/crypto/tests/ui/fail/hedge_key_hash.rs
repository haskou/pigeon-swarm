// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::hedge_key::HedgeKey;

fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    assert_hash::<HedgeKey>();
}
