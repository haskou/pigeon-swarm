// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-263 (ADR 0012 section 4, card PQ-5) through the public API: the
//! frozen v1 password-only wrap of `tests/vectors/wrap_v1.txt` unlocks with its
//! password, and a wrap whose format version is below the floor or unknown is
//! refused by `WrappedRootKey::from_bytes`, which derives nothing. The factor
//! mode is crate-private until card PS-210; its vector is checked in
//! `src/local_protection/wrap_versioning_tests.rs`.
//!
//! Real Argon2id (256 MiB) and AES-256-GCM: run with `--test-threads=1`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::LazyLock;

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::kdf::{RamPolicy, UnlockBudget};
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, WrappedRootKey, unlock_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

const VECTORS: &str = include_str!("vectors/wrap_v1.txt");

struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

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

fn with_version(mut bytes: Vec<u8>, version: u8) -> Vec<u8> {
    bytes[0] = version;
    bytes
}

#[test]
fn the_frozen_v1_password_only_wrap_unlocks_with_its_password() {
    let wrapped = WrappedRootKey::from_bytes(&row("password-only")).expect("v1");
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory: &NoReading,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: pigeon_crypto::kdf::cost::KdfCost::PRODUCTION,
    };
    let password = Password::for_unlock("pigeon frozen wrap v1").expect("password");
    let unlocked = unlock_password_only(&wrapped, &password, RamPolicy::Checked, &environment)
        .expect("the frozen wrap unlocks");
    let (_root_key, raised) = unlocked.into_parts();
    assert!(raised.is_none());
    assert_eq!(wrapped.to_bytes(), row("password-only"));
}

#[test]
fn a_wrap_below_the_floor_is_refused_with_a_typed_error() {
    assert_eq!(
        WrappedRootKey::from_bytes(&with_version(row("password-only"), 0)).err(),
        Some(LocalProtectionError::FormatVersionBelowFloor)
    );
}

#[test]
fn a_wrap_with_an_unknown_version_is_refused_with_a_typed_error() {
    for version in [2, 0x80, 0xff] {
        assert_eq!(
            WrappedRootKey::from_bytes(&with_version(row("password-only"), version)).err(),
            Some(LocalProtectionError::FormatVersionUnknown),
            "version {version}"
        );
    }
}
