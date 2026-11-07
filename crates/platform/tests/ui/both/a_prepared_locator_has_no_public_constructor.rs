// SPDX-License-Identifier: AGPL-3.0-only
//! No crate but `pigeon-platform` makes a prepared name (PS-967, SL-HOLD-PS967 T3,
//! review SL-PS967 item 1): the constructor is private to the `keystore` module.
//! On Linux the call names a private function (E0624); elsewhere the function is
//! compiled out (E0599). The tests run in the Linux image: the expected output
//! below is the Linux one.
use pigeon_platform::keystore::{KeyLocator, PreparedLocator};

fn main() {
    let _prepared = PreparedLocator::new(KeyLocator::default());
}
