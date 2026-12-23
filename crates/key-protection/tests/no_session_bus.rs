// SPDX-License-Identifier: AGPL-3.0-only
//! The test runs of this crate see no session bus.
//!
//! This test runs in the same nextest stage as the tests of the dependent crate
//! and of this crate, and guards every product-path test of that stage. The
//! integration tests of the dependent crate link the library without
//! `cfg(test)`, so an environment without `test_cost()` or `without_key_store()`
//! takes `os_keychain_source()`, and so does
//! the one product path of this crate, `forget_key_store_attempts`; the
//! integration tests of this crate use the store doubles. These tests stay on tier
//! T2 only because the `./dev` image runs them outside a desktop session. This
//! test makes that premise loud: when the T1 store of the product answers
//! anything but `Absent` here, a test that reaches the product store would reach
//! a real credential store, and this test fails first. The tests that are meant to reach one run in the Secret Service
//! stage (`tools/dev/secret-service/run.sh`), which never runs this binary.
//!
//! On macOS the T1 store is the login keychain of the effective user, and `Absent`
//! means only that its file is missing. The test first fails when a login keychain
//! file is there, read from the file system alone and before any keychain call:
//! these packages are proven on Linux, and a native Mac run of them is refused. The
//! check has no platform `cfg` (platform differences live in `pigeon-platform`): on
//! any other system the paths it reads do not exist.

use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{Availability, FactorSource, os_keychain_source};

#[test]
fn a_test_run_outside_the_session_sees_no_session_bus() {
    refuse_a_login_keychain_file();
    let store = os_keychain_source(&KeyProtectionCharter::mint());

    let answered = store.available();

    assert_eq!(
        answered,
        Availability::Absent,
        "the T1 store of the product answers here: a product-path test would reach a real \
         credential store; run the tests outside a desktop session"
    );
}

/// No login keychain file in any home below `/Users`, in `/var/root` or in `$HOME`: a
/// superset of the pinned file of the effective user, so its owner need not be read. No
/// keychain call is made.
fn refuse_a_login_keychain_file() {
    use std::path::PathBuf;

    let mut homes: Vec<PathBuf> = std::fs::read_dir("/Users")
        .into_iter()
        .flatten()
        .flatten()
        .map(|home| home.path())
        .collect();
    homes.push(PathBuf::from("/var/root"));
    homes.extend(std::env::var_os("HOME").map(PathBuf::from));
    for home in homes {
        let keychain = home.join("Library/Keychains/login.keychain-db");
        assert!(
            !keychain.exists(),
            "{} exists: a product-path test would reach the real login keychain; \
             these packages run on Linux only",
            keychain.display()
        );
    }
}
