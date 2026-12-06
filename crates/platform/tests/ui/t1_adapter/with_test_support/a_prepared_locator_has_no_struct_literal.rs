// SPDX-License-Identifier: AGPL-3.0-only
//! Only a T1 adapter of the platform prepares a name.
//! The copy for a build with `test-support` on, of a target whose T1 adapter prepares
//! names (Linux): the help also names the test mint. Twins: `product/`, `no_t1_adapter/`.
use pigeon_platform::keystore::PreparedLocator;

fn main() {
    let _prepared = PreparedLocator {};
}
