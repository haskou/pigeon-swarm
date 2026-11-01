// SPDX-License-Identifier: AGPL-3.0-only
//! Integration test second: compiles `support` into its own unit.

mod support;

#[test]
fn signs() {
    assert_eq!(support::signed(&pigeon_sdk::signer::Signer), 2);
}
