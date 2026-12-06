// SPDX-License-Identifier: AGPL-3.0-only
//! No crate but `pigeon-platform` makes a prepared name:
//! the constructor is private to the `keystore` module.
//! The copy for a target whose T1 adapter prepares names (Linux): the call
//! names a private function (E0624), whatever the features. Its twins for the
//! targets where the function is compiled out are in `no_t1_adapter/`.
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};

fn main() {
    let _prepared = PreparedLocator::new(KeyLocator::default());
}
