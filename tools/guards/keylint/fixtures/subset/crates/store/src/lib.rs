// SPDX-License-Identifier: AGPL-3.0-only
//! A member whose macro call builds a suppression only while the feature `test-support` of the crypto crate is on: in the
//! whole workspace pigeon-node turns it on, in `cargo check -p pigeon-store` without workspace feature unification it is off.

pub fn from_the_feature() -> usize {
    pigeon_crypto::suppressed_with_test_support!(1) //~ REFUSED
}
