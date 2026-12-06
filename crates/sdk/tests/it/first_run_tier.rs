// SPDX-License-Identifier: AGPL-3.0-only
//! The tier of a first run through the product path: the T1 store is the one
//! of the build (`os_keychain_source()`), which no test can replace. Where that
//! store answers absent (a target with no key store adapter; the test runs,
//! which see no session bus: `tests/no_session_bus.rs`), the new profile is
//! password-only, and the SDK says so from the key file on disk.
//!
//! No target `cfg` and no branch on the operating system: the same assertions
//! hold on every target that creates a profile.

#![expect(
    clippy::unwrap_used,
    reason = "integration tests are separate crates, so `allow-unwrap-in-tests` does not reach them: a failed setup is a test failure"
)]

use std::path::{Path, PathBuf};

use pigeon_sdk::{Profile, profile::KeyProtection};

use crate::support;

const PASSWORD: &[u8] = b"sdk test first run password";

/// The file beside the database whose name is the database's plus `suffix`.
fn sibling(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn open_or_create(database: &Path) -> Profile {
    Profile::open_or_create_in(
        database,
        PASSWORD,
        pigeon_crypto::mothers::provisioning_b(),
        &support::test_cost_environment(),
    )
    .unwrap()
}

#[test]
fn a_product_first_run_without_a_key_store_is_password_only() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");

    let created = open_or_create(&database);

    assert_eq!(
        created.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert!(sibling(&database, ".rootkey").exists(), "the key file");
    assert!(
        !sibling(&database, ".locator-10").exists(),
        "a password-only profile names no item of a key store"
    );
    assert!(
        !sibling(&database, ".t1-attempts").exists(),
        "no key store set-up was attempted"
    );

    // The answer is read from the key file, so it is the same after the
    // profile is closed and opened again with its password.
    drop(created);
    let reopened = open_or_create(&database);

    assert_eq!(
        reopened.key_protection().unwrap(),
        KeyProtection::PasswordOnly
    );
    assert!(!sibling(&database, ".locator-10").exists());
    assert!(!sibling(&database, ".t1-attempts").exists());
}
