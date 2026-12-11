// SPDX-License-Identifier: AGPL-3.0-only
//! An integration test of a member that depends on the crypto crate only for its tests.

#[test]
fn a_dev_dependent_leaks() {
    let _ = pigeon_crypto::suppressed!(1); //~ REFUSED
}
