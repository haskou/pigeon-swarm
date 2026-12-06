// SPDX-License-Identifier: AGPL-3.0-only
//! Only a T1 adapter of the platform prepares a name.
//! The copy for a build with `test-support` on, of a target with no T1 adapter that
//! prepares names: the help names only the test mint. Twins: `product/`, `t1_adapter/`.
use pigeon_platform::keystore::PreparedLocator;

fn main() {
    let _prepared = PreparedLocator {};
}
