// SPDX-License-Identifier: AGPL-3.0-only
//! Only a T1 adapter of the platform prepares a name (PS-967, SL-HOLD-PS967 T3).
//! The copy for a build with `test-support` on: the help also names the test
//! mint. Its twin in `product/` (card PS-976).
use pigeon_platform::keystore::PreparedLocator;

fn main() {
    let _prepared = PreparedLocator {};
}
