// SPDX-License-Identifier: AGPL-3.0-only
//! Only a T1 adapter of the platform prepares a name.
//! The copy for a product build (`test-support` off): the help names only the
//! constructors a product build has. Its twin in `with_test_support/`.
use pigeon_platform::keystore::PreparedLocator;

fn main() {
    let _prepared = PreparedLocator {};
}
