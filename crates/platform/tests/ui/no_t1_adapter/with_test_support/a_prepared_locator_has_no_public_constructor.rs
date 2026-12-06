// SPDX-License-Identifier: AGPL-3.0-only
//! No crate but `pigeon-platform` makes a prepared name:
//! the constructor is private to the `keystore` module.
//! The copy for a build with `test-support` on, of a target with no T1 adapter that
//! prepares names (every target but Linux): the function is compiled out (E0599),
//! and the note names the test mint. Twins: `product/`, `t1_adapter/both/`.
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};

fn main() {
    let _prepared = PreparedLocator::new(KeyLocator::default());
}
