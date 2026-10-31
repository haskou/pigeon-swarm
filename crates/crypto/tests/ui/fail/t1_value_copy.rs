// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_platform::keystore::T1Value;

fn assert_copy<T: Copy>() {}

fn main() {
    assert_copy::<T1Value>();
}
