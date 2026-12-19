// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 set-up, the T1 re-wrap of an existing root key and the T2 fallback through the public API
//! (ADR 0008 section 2.3 rules 3 and 5), with real Argon2id and AES-256-GCM.
//!
//! D24 and the re-wrap are `#[ignore]` and run only under `just secret-service`: a real
//! `dbus-daemon` and `gnome-keyring-daemon` in a fresh session
//! (`tools/dev/secret-service/session.sh`), and it panics without them, never skips.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::{RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::database_key::create_database_key;
use pigeon_crypto::local_protection::factor_modes::os_keychain::{
    create_with_os_keychain, rewrap_onto_os_keychain,
};
use pigeon_crypto::local_protection::factor_modes::{FactorAccess, unlock_with_factor};
use pigeon_crypto::local_protection::protection::{ProtectionLevel, UnlockMode};
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, WrappedRootKey, create_password_only,
    unlock_password_only,
};
use pigeon_crypto::mothers::doubles::UnknownMemory;
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::keystore::{
    Availability, FactorSource as _, FirstRunTier, KeyLocator, RecordedAttempt, os_keychain_source,
    select_first_run_tier,
};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_platform::profile_lock::ProfileLock;

const SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

/// A clock that never moves; no test of this file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn desktop(gate: &UpgradeGate) -> UnlockEnvironment<'_> {
    UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &UnknownMemory,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: pigeon_crypto::kdf::cost::KdfCost::PRODUCTION,
    }
}

/// The oracle script (tools/dev/secret-service/control.py).
fn control(arguments: &[&str]) -> String {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev/secret-service/control.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .args(arguments)
        .output()
        .expect("python3 can be started");
    assert!(
        output.status.success(),
        "control {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("the control script prints text")
}

/// The account attribute of a T1 locator: what follows its fixed prefix.
fn account_in(locator: &[u8]) -> &str {
    let (_prefix, account) = std::str::from_utf8(locator)
        .expect("an ASCII locator")
        .split_once(':')
        .expect("a T1 locator has a prefix");
    account
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn t1_set_up_through_the_real_store_opens_and_a_replaced_value_does_not() {
    assert!(
        std::env::var_os("PIGEON_SECRET_SERVICE_SESSION").is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
    control(&["start-keyring"]);
    let gate = UpgradeGate::new();
    let environment = desktop(&gate);
    let password = Password::for_set("a long test password for the t1 set-up").expect("password");
    let seed = Seed::from_provisioning(SEED).expect("a canonical seed");
    let source = os_keychain_source(&KeyProtectionCharter::mint());
    // The caller prepares the name and records it durably before the set-up
    // (`KeyFiles::record_attempt`); this test writes no attempt list, so it mints
    // the attempt under a lock of its own.
    let prepared = source
        .prepare_locator()
        .expect("the store names the next item")
        .locator()
        .clone();
    let directory = tempfile::tempdir().expect("a temporary directory");
    let mut lock = ProfileLock::acquire(&directory.path().join("profile.db")).expect("a lock");
    let attempt = RecordedAttempt::for_tests(&mut lock, prepared.clone());

    let (_root_key, wrapped, protection, returned) = create_with_os_keychain(
        &password,
        &source,
        attempt,
        &seed,
        &SystemClock,
        &environment,
        &KeyProtectionCharter::mint(),
    )
    .expect("the T1 set-up through the real store");
    assert_eq!(protection.level(), ProtectionLevel::SystemLogin);
    assert_eq!(protection.mode(), UnlockMode::Password);
    let locator: KeyLocator = returned.locator().clone();
    drop(returned);
    assert_eq!(locator.bytes(), prepared.bytes(), "the recorded name");

    let access = FactorAccess::new(&source, &locator);
    unlock_with_factor(
        &wrapped,
        Some(&password),
        access,
        RamPolicy::Checked,
        &|| {},
        &environment,
        &KeyProtectionCharter::mint(),
    )
    .expect("the wrap opens with the stored value");

    let listed = control(&["search", account_in(locator.bytes())]);
    let item = listed
        .strip_prefix("unlocked ")
        .expect("one unlocked item")
        .trim();
    control(&["overwrite", item, &"5a".repeat(32)]);
    let refused = unlock_with_factor(
        &wrapped,
        Some(&password),
        FactorAccess::new(&source, &locator),
        RamPolicy::Checked,
        &|| {},
        &environment,
        &KeyProtectionCharter::mint(),
    );
    assert_eq!(
        refused.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

/// A T2 profile is
/// re-wrapped onto T1 twice through the real store, each time under a name of its
/// own; the second wrap opens with its own item, and the value of the first,
/// superseded item does not open it (ADR 0013 row 20: a new value per re-wrap).
#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn a_rewrap_through_the_real_store_opens_and_the_superseded_value_does_not() {
    assert!(
        std::env::var_os("PIGEON_SECRET_SERVICE_SESSION").is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
    control(&["start-keyring"]);
    let gate = UpgradeGate::new();
    let environment = desktop(&gate);
    let password = Password::for_set("a long test password for the t1 move").expect("password");
    let (root_key, current) =
        create_password_only(&password, &environment, &KeyProtectionCharter::mint())
            .expect("the password-only wrap");
    let (_, database_key) = create_database_key(&root_key).expect("the database key");
    let source = os_keychain_source(&KeyProtectionCharter::mint());
    let directory = tempfile::tempdir().expect("a temporary directory");
    let mut lock = ProfileLock::acquire(&directory.path().join("profile.db")).expect("a lock");
    // As the T1 set-up case: the names are prepared by the store, and the attempts
    // minted under a lock of this test (it writes no attempt list).
    let mut rewrap = || -> (WrappedRootKey, KeyLocator) {
        let name = source
            .prepare_locator()
            .expect("the store names the next item")
            .locator()
            .clone();
        let token = rewrap_onto_os_keychain(
            &current,
            &database_key,
            &password,
            &source,
            RecordedAttempt::for_tests(&mut lock, name.clone()),
            &SystemClock,
            &environment,
            &KeyProtectionCharter::mint(),
        )
        .expect("the re-wrap through the real store");
        (token.wrap().clone(), name)
    };
    let (_superseded_wrap, superseded) = rewrap();
    let (wrapped, locator) = rewrap();
    assert_ne!(superseded.bytes(), locator.bytes(), "a name per re-wrap");

    unlock_with_factor(
        &wrapped,
        Some(&password),
        FactorAccess::new(&source, &locator),
        RamPolicy::Checked,
        &|| {},
        &environment,
        &KeyProtectionCharter::mint(),
    )
    .expect("the second wrap opens with its own item");
    let refused = unlock_with_factor(
        &wrapped,
        Some(&password),
        FactorAccess::new(&source, &superseded),
        RamPolicy::Checked,
        &|| {},
        &environment,
        &KeyProtectionCharter::mint(),
    );
    assert_eq!(
        refused.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor),
        "the superseded value is not a factor of the new wrap"
    );
}

#[test]
fn t2_on_an_absent_keychain_needs_a_password() {
    assert_eq!(
        select_first_run_tier(Availability::Absent, || Availability::Absent),
        FirstRunTier::PasswordOnly
    );
    assert!(Password::for_set("").is_err(), "T2 has no empty password");

    let gate = UpgradeGate::new();
    let environment = desktop(&gate);
    let password = Password::for_set("a long test password for tier two").expect("password");
    let (_root_key, wrapped) =
        create_password_only(&password, &environment, &KeyProtectionCharter::mint())
            .expect("the password-only wrap");

    unlock_password_only(
        &wrapped,
        &password,
        RamPolicy::Checked,
        &|| {},
        &environment,
        &KeyProtectionCharter::mint(),
    )
    .expect("the password opens it");
    let other = Password::for_unlock("another password").expect("password");
    assert_eq!(
        unlock_password_only(
            &wrapped,
            &other,
            RamPolicy::Checked,
            &|| {},
            &environment,
            &KeyProtectionCharter::mint()
        )
        .err(),
        Some(LocalProtectionError::WrongPasswordOrFactor),
    );
}
