// SPDX-License-Identifier: AGPL-3.0-only
//! Only a T1 adapter of the platform prepares a name.
//! The copy for a product build (`test-support` off) of a target whose T1 adapter prepares
//! names (Linux): the help names its constructor. Twins: `with_test_support/`, `no_t1_adapter/`.
use pigeon_platform::keystore::PreparedLocator;

fn main() {
    let _prepared = PreparedLocator {};
}
