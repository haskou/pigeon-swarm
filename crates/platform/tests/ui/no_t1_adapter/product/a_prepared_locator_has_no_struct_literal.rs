// SPDX-License-Identifier: AGPL-3.0-only
//! Only a T1 adapter of the platform prepares a name.
//! The copy for a product build (`test-support` off) of a target with no T1 adapter
//! that prepares names: no constructor to name. Twins: `with_test_support/`, `t1_adapter/`.
use pigeon_platform::keystore::PreparedLocator;

fn main() {
    let _prepared = PreparedLocator {};
}
