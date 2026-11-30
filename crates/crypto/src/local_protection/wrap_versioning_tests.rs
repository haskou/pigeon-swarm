// SPDX-License-Identifier: AGPL-3.0-only
//! The wrap format is versioned (ADR 0012 section 4).
//!
//! A frozen v1 wrap of each password mode (`tests/vectors/wrap_v1.txt`) still
//! unlocks with its password and factor; a format version below the floor, or
//! above the newest, is refused with a typed error before any key derivation.
//! The public password-only path is also covered from outside the crate in
//! `tests/it/wrap_versioning.rs`; the factor-mode vector is checked here.
//!
//! Real Argon2id and AES-256-GCM throughout (the frozen wraps are at the
//! 256 MiB floor), so each unlock holds `exclusive_memory_lock`. The memory
//! probe and the monotonic clock are platform readings, not cryptography.

use std::sync::LazyLock;

use pigeon_platform::capability::Presence;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::engine::{self, Secrets};
use super::factor_modes::GatedFactor;
use super::format::{FORMAT_VERSION, MIN_FORMAT_VERSION};
use super::{PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, WrappedRootKey};
use crate::error::LocalProtectionError;
use crate::kdf::{RamPolicy, UnlockBudget};
use crate::password::Password;
use crate::test_support::exclusive_memory_lock;

const VECTORS: &str = include_str!("../../tests/vectors/wrap_v1.txt");

/// The password of both frozen wraps.
pub(crate) const PASSWORD: &str = "pigeon frozen wrap v1";

/// The factor bytes of the frozen password-and-factor wrap (its kind is
/// `0x01`, macos-se).
pub(crate) const FROZEN_FACTOR: [u8; 32] = [0x5a; 32];

/// The frozen password-only wrap and the root key it seals.
///
/// A real Argon2id wrap at the 256 MiB floor, derived once when the vector was
/// written. A test whose subject is not the writer opens it instead of
/// deriving a wrap of its own: nextest runs every test in its own process, so
/// a fixture built once per process would still derive once per test.
pub(crate) fn frozen_password_only() -> (RootKey, WrappedRootKey) {
    frozen("password-only", "po-root-key")
}

/// The frozen password-and-factor wrap (factor [`FROZEN_FACTOR`], kind
/// `0x01`) and the root key it seals; see [`frozen_password_only`].
pub(crate) fn frozen_password_and_factor() -> (RootKey, WrappedRootKey) {
    frozen("password-and-factor", "paf-root-key")
}

fn frozen(wrap: &str, root_key: &str) -> (RootKey, WrappedRootKey) {
    let wrapped = WrappedRootKey::from_bytes(&frozen_wrap(wrap)).expect("a frozen v1 wrap");
    (RootKey::from_test_bytes(row(root_key)), wrapped)
}

/// No memory reading: no raise is tried, so the frozen wrap is not rewritten.
struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A clock that never moves; no test of this file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn row<const N: usize>(key: &str) -> [u8; N] {
    let prefix = format!("{key} = ");
    let mut rows = VECTORS
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    let bytes: Vec<u8> = (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("row length")
}

fn frozen_wrap(key: &str) -> Vec<u8> {
    row::<94>(key).to_vec()
}

fn with_environment<T>(run: impl FnOnce(&UnlockEnvironment<'_>) -> T) -> T {
    let gate = UpgradeGate::new();
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &NoReading,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: crate::kdf::cost::KdfCost::PRODUCTION,
    };
    run(&environment)
}

fn with_version(mut bytes: Vec<u8>, version: u8) -> Vec<u8> {
    bytes[0] = version;
    bytes
}

/// The frozen v1 wrap of the password-and-factor mode unlocks.
#[test]
fn the_frozen_v1_password_and_factor_wrap_unlocks_with_its_password_and_factor() {
    let _lock = exclusive_memory_lock();
    let wrapped = WrappedRootKey::from_bytes(&frozen_wrap("password-and-factor")).expect("v1");
    let password = Password::for_unlock(PASSWORD).expect("password");
    let factor = GatedFactor::from_test_bytes(FROZEN_FACTOR, Presence::NotEnforced);
    let secrets = Secrets::PasswordAndFactor {
        password: &password,
        factor: &factor,
    };
    let unlocked = with_environment(|environment| {
        engine::unlock(&wrapped, &secrets, RamPolicy::Checked, environment)
    })
    .expect("the frozen wrap unlocks");
    let (root_key, raised) = unlocked.into_parts();
    assert!(root_key.same_as(&RootKey::from_test_bytes(row("paf-root-key"))));
    assert!(raised.is_none(), "nothing was rewritten");
    assert_eq!(wrapped.to_bytes(), frozen_wrap("password-and-factor"));
}

/// Control of the test above: the same frozen wrap does not open with a wrong
/// factor, so the success above is the vector and not an open lock.
#[test]
fn the_frozen_v1_password_and_factor_wrap_stays_closed_to_a_wrong_factor() {
    let _lock = exclusive_memory_lock();
    let wrapped = WrappedRootKey::from_bytes(&frozen_wrap("password-and-factor")).expect("v1");
    let password = Password::for_unlock(PASSWORD).expect("password");
    let wrong = GatedFactor::from_test_bytes([0x5b; 32], Presence::NotEnforced);
    let secrets = Secrets::PasswordAndFactor {
        password: &password,
        factor: &wrong,
    };
    let result = with_environment(|environment| {
        engine::unlock(&wrapped, &secrets, RamPolicy::Checked, environment)
    });
    assert_eq!(
        result.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

/// The current writer is still the frozen layout: the version byte it writes
/// is the newest, and the frozen wraps carry it (AG4, AG9).
#[test]
fn the_frozen_wraps_carry_the_newest_version_the_writer_writes() {
    for key in ["password-and-factor", "password-only"] {
        assert_eq!(frozen_wrap(key)[0], FORMAT_VERSION, "{key}");
    }
}

/// Below the floor, for both password modes. The wrap is
/// otherwise the frozen, authentic one, so only its version stands in the way.
#[test]
fn a_wrap_below_the_floor_is_refused_before_any_key_derivation() {
    for key in ["password-and-factor", "password-only"] {
        let below = with_version(frozen_wrap(key), 0);
        assert_eq!(
            WrappedRootKey::from_bytes(&below).err(),
            Some(LocalProtectionError::FormatVersionBelowFloor),
            "{key}"
        );
    }
}

/// An unknown (newer) version is refused.
#[test]
fn a_wrap_with_an_unknown_version_is_refused_before_any_key_derivation() {
    for key in ["password-and-factor", "password-only"] {
        for version in [FORMAT_VERSION + 1, 2, 0x80, 0xff] {
            let unknown = with_version(frozen_wrap(key), version);
            assert_eq!(
                WrappedRootKey::from_bytes(&unknown).err(),
                Some(LocalProtectionError::FormatVersionUnknown),
                "{key} version {version}"
            );
        }
    }
}

/// "Before any key derivation": the version is checked before the KDF header,
/// the mode or the length. A header that would demand 4 GiB of Argon2 memory
/// (`m`, header offset 2..6), or an absurd number of passes (`t`, offset
/// 6..10), or a wrap only 4 bytes long, still gets the version error, so
/// nothing past the first byte was looked at.
#[test]
fn the_version_is_checked_before_the_header_the_mode_and_the_length() {
    let mut huge_memory = frozen_wrap("password-only");
    huge_memory[4 + 2..4 + 6].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut huge_passes = frozen_wrap("password-only");
    huge_passes[4 + 6..4 + 10].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut cases: Vec<(Vec<u8>, LocalProtectionError)> = Vec::new();
    for header_fault in [huge_memory, huge_passes] {
        cases.push((
            with_version(header_fault.clone(), 0),
            LocalProtectionError::FormatVersionBelowFloor,
        ));
        cases.push((
            with_version(header_fault, 2),
            LocalProtectionError::FormatVersionUnknown,
        ));
    }
    cases.push((
        vec![0, 0xff, 0xff, 0xff],
        LocalProtectionError::FormatVersionBelowFloor,
    ));
    cases.push((
        vec![2, 0xff, 0xff, 0xff],
        LocalProtectionError::FormatVersionUnknown,
    ));
    for (bytes, expected) in cases {
        assert_eq!(WrappedRootKey::from_bytes(&bytes).err(), Some(expected));
    }
}

/// Control: at the right version the same faults are the KDF header's own
/// refusal, so the cases above would fail without the version check.
#[test]
fn the_same_header_faults_at_version_one_are_header_errors() {
    for (range, fault) in [(4 + 2..4 + 6, "memory"), (4 + 6..4 + 10, "passes")] {
        let mut bytes = frozen_wrap("password-only");
        bytes[range].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            matches!(
                WrappedRootKey::from_bytes(&bytes).err(),
                Some(LocalProtectionError::Kdf(_))
            ),
            "{fault}"
        );
    }
}

/// Control for the two refusals: a version byte inside the window on the same
/// bytes is read, so the refusals above are the version and not the rest.
#[test]
fn the_frozen_wraps_are_read_at_the_floor_and_at_the_newest() {
    for key in ["password-and-factor", "password-only"] {
        for version in [MIN_FORMAT_VERSION, FORMAT_VERSION] {
            let read = WrappedRootKey::from_bytes(&with_version(frozen_wrap(key), version));
            assert!(read.is_ok(), "{key} version {version}");
        }
    }
}
