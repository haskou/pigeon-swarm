// SPDX-License-Identifier: AGPL-3.0-only
//! The test runs of this crate see no session bus.
//!
//! This test runs in the same nextest stage as the tests of the dependent crate
//! and of this crate, and guards every product-path test of that stage. The
//! integration tests of the dependent crate link the library without
//! `cfg(test)`, so the ports they build take `os_keychain_source()`, and so does
//! the one product path of this crate, `forget_key_store_attempts`; the
//! integration tests of this crate use the store doubles. These tests stay on tier
//! T2 only because the `./dev` image runs them outside a desktop session. This
//! test makes that premise loud: when the T1 store of the product answers
//! anything but `Absent` here, a test that reaches the product store would reach
//! a real credential store, and this test fails first. The tests that are meant to reach one run in the Secret Service
//! stage (`tools/dev/secret-service/run.sh`), which never runs this binary.

use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{Availability, FactorSource, os_keychain_source};

#[test]
fn a_test_run_outside_the_session_sees_no_session_bus() {
    let store = os_keychain_source(&KeyProtectionCharter::mint());

    let answered = store.available();

    assert_eq!(
        answered,
        Availability::Absent,
        "the T1 store of the product answers here: a product-path test would reach a real \
         credential store; run the tests outside a desktop session"
    );
}
