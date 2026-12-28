// SPDX-License-Identifier: AGPL-3.0-only
//! The versioned wrap format (ADR 0012 section 4, PQ-5) through the public API: the
//! frozen v1 password-only wrap of `tests/vectors/wrap_v1.txt` unlocks with its
//! password. The factor-mode vector and the refused versions are checked in
//! `src/local_protection/wrap_versioning_tests.rs`.
//!
//! Real Argon2id (256 MiB) and AES-256-GCM: run with `--test-threads=1`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::LazyLock;

use pigeon_crypto::kdf::{RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, WrappedRootKey, unlock_password_only,
};
use pigeon_crypto::mothers::doubles::UnknownMemory;
use pigeon_crypto::password::Password;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::monotonic::ManualMonotonicClock;

const VECTORS: &str = crate::vector_files::WRAP_V1;

/// A clock that never moves; no test of this file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn row(key: &str) -> Vec<u8> {
    let prefix = format!("{key} = ");
    let value = VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no row {key}"));
    (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn the_frozen_v1_password_only_wrap_unlocks_with_its_password() {
    let wrapped = WrappedRootKey::from_bytes(&row("password-only")).expect("v1");
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &UnknownMemory,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: pigeon_crypto::kdf::cost::KdfCost::PRODUCTION,
    };
    let password = Password::for_unlock("pigeon frozen wrap v1").expect("password");
    let unlocked = unlock_password_only(
        &wrapped,
        &password,
        RamPolicy::Checked,
        &|| {},
        &environment,
        &KeyProtectionCharter::mint(),
    )
    .expect("the frozen wrap unlocks");
    let (_root_key, raised) = unlocked.into_parts(&KeyProtectionCharter::mint());
    assert!(raised.is_none());
    assert_eq!(wrapped.to_bytes(), row("password-only"));
}
