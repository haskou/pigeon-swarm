// SPDX-License-Identifier: AGPL-3.0-only
//! The test runs of this crate see no session bus (card PS-959, holder
//! SL-HOLD-PS959-r2 H15 and N1).
//!
//! The integration tests of the crate go through the product path, whose T1
//! store is `os_keychain_source()`: no test can hand a profile another store. So
//! they stay on tier T2 only because the `./dev` image runs them outside a
//! desktop session. This test makes that premise loud: when the T1 store of the
//! product answers anything but `Absent` here, every product-path test of the
//! crate would reach a real credential store, and this test fails first. The
//! tests that are meant to reach one run in the Secret Service stage
//! (`tools/dev/secret-service/run.sh`), which never runs this binary.

use pigeon_platform::keystore::{Availability, FactorSource, os_keychain_source};

#[test]
fn a_test_run_outside_the_session_sees_no_session_bus() {
    let store = os_keychain_source();

    #[expect(
        clippy::disallowed_methods,
        reason = "the premise of every product-path test of the crate: the T1 store of the product answers Absent outside a session (card PS-959, holder SL-HOLD-PS959-r2 N1)"
    )]
    let answered = store.available();

    assert_eq!(
        answered,
        Availability::Absent,
        "the T1 store of the product answers here: the product-path tests of this \
         crate would reach a real credential store; run them outside a desktop session"
    );
}
