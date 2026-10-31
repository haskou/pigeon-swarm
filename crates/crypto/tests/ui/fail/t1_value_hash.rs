// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn assert_hash<T: std::hash::Hash>() {}

fn main() {
    assert_hash::<T1Value>();
}
