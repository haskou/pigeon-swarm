// SPDX-License-Identifier: AGPL-3.0-only
//! No crate but `pigeon-platform` makes a prepared name:
//! the constructor is private to the `keystore` module.
//! The copy for a product build (`test-support` off) of a target with no T1 adapter
//! that prepares names (every target but Linux): the function is compiled out, so
//! the call names nothing (E0599). Twins: `with_test_support/`, `t1_adapter/both/`.
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};

fn main() {
    let _prepared = PreparedLocator::new(KeyLocator::default());
}
