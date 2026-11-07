// SPDX-License-Identifier: AGPL-3.0-only
//! Only a T1 adapter of the platform prepares a name (PS-967, SL-HOLD-PS967 T3).
//! The copy for a product build (`test-support` off): the help names only the
//! constructors a product build has. Its twin in `with_test_support/` (card PS-976).
use pigeon_platform::keystore::PreparedLocator;

fn main() {
    let _prepared = PreparedLocator {};
}
