// SPDX-License-Identifier: AGPL-3.0-only
//! An integration test is outside the adapter.

#[test]
fn an_integration_test_leaks() {
    let _ = pigeon_crypto::leak_public(); //~ KEY
}
