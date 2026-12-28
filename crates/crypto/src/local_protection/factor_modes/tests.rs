// SPDX-License-Identifier: AGPL-3.0-only
//! The factor modes take presence from the adapter
//! of the wrap's kind, ask it before the raw output, and never call the
//! adapter for a factor when the gate refuses.
//!
//! Only the no-password mode runs here (no Argon2): real `hash_to_curve`,
//! P-256, HKDF-SHA-256 and AES-256-GCM. The password-and-factor paths run in
//! `local_protection::tests` (the Argon2 group). The adapter is the counting
//! `TestSource` (software ECDH with the ADR 0008 section 2.11 device scalar);
//! the memory probe and the clocks are platform readings with fixed values.

use std::sync::LazyLock;

use crate::mothers::doubles::UnknownMemory;
use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::{
    FactorKind, FactorSourceError, KeyLocator, KeyLossReason, TemporaryReason,
};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::factor::FactorError;
use crate::factor::test_source::{Behaviour, TestSource};
use crate::kdf::UnlockBudget;
use crate::local_protection::UpgradeGate;

/// The ADR 0008 section 2.11 device scalar (`40 41 .. 5f`).
const DEVICE_SCALAR: [u8; 32] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];
const SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const NOT_ALLOWED: Option<LocalProtectionError> = Some(LocalProtectionError::ModeNotAllowed);

/// A clock that never moves; no test of this file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn environment(rule: PasswordRule, gate: &UpgradeGate) -> UnlockEnvironment<'_> {
    UnlockEnvironment {
        password_rule: rule,
        memory: &UnknownMemory,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: crate::kdf::cost::KdfCost::PRODUCTION,
    }
}

fn ecdh(kind: FactorKind, presence: Presence) -> TestSource {
    TestSource::new(kind, presence, Behaviour::SoftwareEcdh(DEVICE_SCALAR))
}

fn locator() -> KeyLocator {
    KeyLocator::new(b"a key name".to_vec())
}

fn seed() -> Seed {
    Seed::from_provisioning(SEED).expect("canonical")
}

/// Creates a no-password `windows-tpm` wrap on a desktop through the adapter.
fn no_password_wrap(gate: &UpgradeGate) -> (RootKey, WrappedRootKey) {
    let source = ecdh(FactorKind::WindowsTpm, Presence::Enforced);
    let locator = locator();
    create_with_factor_ungated(
        None,
        FactorAccess::new(&source, &locator),
        &seed(),
        &clock_at_millis(1_792_800_000_000),
        &environment(PasswordRule::Optional, gate),
    )
    .expect("an allowed pair")
}

/// The whole path: create without a password, then unlock, through the
/// adapter only; the factor is asked twice at creation, once at unlock, each
/// time after the presence report.
#[test]
fn a_no_password_wrap_is_created_and_opened_through_the_adapter() {
    let gate = UpgradeGate::new();
    let desktop = environment(PasswordRule::Optional, &gate);
    let source = ecdh(FactorKind::WindowsTpm, Presence::Enforced);
    let locator = locator();
    let access = FactorAccess::new(&source, &locator);
    let (root_key, wrapped) = create_with_factor_ungated(
        None,
        access,
        &seed(),
        &clock_at_millis(1_792_800_000_000),
        &desktop,
    )
    .expect("create");
    assert_eq!(source.call_order(), "prr");
    assert_eq!(wrapped.factor_kind_id(), 0x02);
    let (opened, raised) =
        unlock_with_factor_ungated(&wrapped, None, access, RamPolicy::Checked, &|| {}, &desktop)
            .expect("unlock")
            .into_parts_ungated();
    assert!(opened.same_as(&root_key));
    assert!(raised.is_none(), "no password, nothing to raise");
    assert_eq!(source.call_order(), "prrpr");
}

/// The counting adapter proves that no factor call happens when
/// the gate refuses on write: `linux-tpm`, a key without "presence enforced",
/// a T1 kind, and a caller whose platform rule makes the password mandatory.
#[test]
fn no_factor_call_happens_when_the_gate_refuses_a_new_wrap() {
    let refused = [
        (
            FactorKind::LinuxTpm,
            Presence::Enforced,
            PasswordRule::Optional,
        ),
        (
            FactorKind::WindowsTpm,
            Presence::NotEnforced,
            PasswordRule::Optional,
        ),
        (
            FactorKind::WindowsTpmRsa,
            Presence::NotEnforced,
            PasswordRule::Optional,
        ),
        (
            FactorKind::OsKeychain,
            Presence::Enforced,
            PasswordRule::Optional,
        ),
        (
            FactorKind::WindowsTpm,
            Presence::Enforced,
            PasswordRule::Mandatory,
        ),
    ];
    for (kind, presence, rule) in refused {
        let gate = UpgradeGate::new();
        let source = ecdh(kind, presence);
        let locator = locator();
        let result = create_with_factor_ungated(
            None,
            FactorAccess::new(&source, &locator),
            &seed(),
            &clock_at_millis(1_792_800_000_000),
            &environment(rule, &gate),
        );
        assert_eq!(result.err(), NOT_ALLOWED, "{kind:?} {presence:?} {rule:?}");
        assert_eq!(source.raw_calls(), 0, "{kind:?}: no factor call");
        // An `os-keychain` adapter is refused before it is asked
        // anything (only the T1 set-up draws and stores a T1 value).
        let asked = if kind == FactorKind::OsKeychain {
            ""
        } else {
            "p"
        };
        assert_eq!(
            source.call_order(),
            asked,
            "{kind:?}: presence asked, then refused"
        );
    }
}

/// On read: the presence report comes from the adapter, so an
/// adapter that does not report "presence enforced" cannot open a
/// no-password wrap, and is not asked for a factor.
#[test]
fn no_factor_call_happens_when_the_gate_refuses_an_unlock() {
    let gate = UpgradeGate::new();
    let (_, wrapped) = no_password_wrap(&gate);
    let source = ecdh(FactorKind::WindowsTpm, Presence::NotEnforced);
    let locator = locator();
    let desktop = environment(PasswordRule::Optional, &gate);
    let result = unlock_with_factor_ungated(
        &wrapped,
        None,
        FactorAccess::new(&source, &locator),
        RamPolicy::Checked,
        &|| {},
        &desktop,
    );
    assert_eq!(result.err(), NOT_ALLOWED);
    assert_eq!(source.call_order(), "p");
    let mandatory = environment(PasswordRule::Mandatory, &gate);
    let enforced = ecdh(FactorKind::WindowsTpm, Presence::Enforced);
    let result = unlock_with_factor_ungated(
        &wrapped,
        None,
        FactorAccess::new(&enforced, &locator),
        RamPolicy::Checked,
        &|| {},
        &mandatory,
    );
    assert_eq!(result.err(), NOT_ALLOWED);
    assert_eq!(enforced.raw_calls(), 0);
}

/// ADR 0008 section 2.7 rule 4: an adapter of another kind than the wrap's
/// is a temporary failure, asked for nothing (neither presence nor factor).
#[test]
fn an_adapter_of_another_kind_cannot_open_the_wrap_and_is_not_asked() {
    let gate = UpgradeGate::new();
    let (_, wrapped) = no_password_wrap(&gate);
    let other = ecdh(FactorKind::WindowsTpmRsa, Presence::Enforced);
    let locator = locator();
    let result = unlock_with_factor_ungated(
        &wrapped,
        None,
        FactorAccess::new(&other, &locator),
        RamPolicy::Checked,
        &|| {},
        &environment(PasswordRule::Optional, &gate),
    );
    assert_eq!(
        result.err(),
        Some(LocalProtectionError::Factor(FactorError::Temporary(
            TemporaryReason::WrongAdapter
        )))
    );
    assert_eq!(other.call_order(), "");
}

/// A password given for a no-password wrap does not fit its mode: refused
/// after the gate and before any factor call.
#[test]
fn a_password_for_a_no_password_wrap_is_refused_before_the_factor_call() {
    let gate = UpgradeGate::new();
    let (_, wrapped) = no_password_wrap(&gate);
    let source = ecdh(FactorKind::WindowsTpm, Presence::Enforced);
    let locator = locator();
    let password = Password::for_unlock("not needed here").expect("password");
    let result = unlock_with_factor_ungated(
        &wrapped,
        Some(&password),
        FactorAccess::new(&source, &locator),
        RamPolicy::Checked,
        &|| {},
        &environment(PasswordRule::Optional, &gate),
    );
    assert_eq!(
        result.err(),
        Some(LocalProtectionError::InputsDoNotMatchMode)
    );
    assert_eq!(source.call_order(), "p");
}

/// A new password must come from `Password::for_set`: refused before the
/// adapter is asked anything.
#[test]
fn a_new_password_not_checked_for_set_is_refused_before_the_adapter_is_asked() {
    let gate = UpgradeGate::new();
    let source = ecdh(FactorKind::WindowsTpm, Presence::Enforced);
    let locator = locator();
    let password = Password::for_unlock("an unchecked password").expect("password");
    let result = create_with_factor_ungated(
        Some(&password),
        FactorAccess::new(&source, &locator),
        &seed(),
        &clock_at_millis(1_792_800_000_000),
        &environment(PasswordRule::Optional, &gate),
    );
    assert_eq!(result.err(), Some(LocalProtectionError::PasswordNotForSet));
    assert_eq!(source.call_order(), "");
}

/// ADR 0008 section 2.8 rule 2 through the public path: an adapter returning
/// zero bytes, or a different value each time, makes no wrap.
#[test]
fn a_faulty_adapter_makes_no_wrap() {
    for behaviour in [Behaviour::Fixed(vec![0; 32]), Behaviour::DifferentEachCall] {
        let gate = UpgradeGate::new();
        let source = TestSource::new(FactorKind::WindowsTpm, Presence::Enforced, behaviour);
        let locator = locator();
        let result = create_with_factor_ungated(
            None,
            FactorAccess::new(&source, &locator),
            &seed(),
            &clock_at_millis(1_792_800_000_000),
            &environment(PasswordRule::Optional, &gate),
        );
        assert_eq!(
            result.err(),
            Some(LocalProtectionError::Factor(FactorError::Temporary(
                TemporaryReason::AdapterFault
            )))
        );
    }
}

/// Key loss reported by the adapter reaches the caller as key loss (ADR 0008
/// section 2.3 rule 1), so the UI offers the restore from the seed.
#[test]
fn key_loss_reported_by_the_adapter_reaches_the_caller() {
    let gate = UpgradeGate::new();
    let (_, wrapped) = no_password_wrap(&gate);
    let lost = TestSource::new(
        FactorKind::WindowsTpm,
        Presence::Enforced,
        Behaviour::Fail(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
    );
    let locator = locator();
    let result = unlock_with_factor_ungated(
        &wrapped,
        None,
        FactorAccess::new(&lost, &locator),
        RamPolicy::Checked,
        &|| {},
        &environment(PasswordRule::Optional, &gate),
    );
    assert_eq!(
        result.err(),
        Some(LocalProtectionError::Factor(FactorError::KeyLost(
            KeyLossReason::KeyRejected
        )))
    );
}

/// A different device key (another software scalar) gives another factor:
/// the wrap stays closed, as the AEAD decides.
#[test]
fn another_device_key_does_not_open_the_wrap() {
    let gate = UpgradeGate::new();
    let (_, wrapped) = no_password_wrap(&gate);
    let mut other_scalar = DEVICE_SCALAR;
    other_scalar[31] ^= 1;
    let other = TestSource::new(
        FactorKind::WindowsTpm,
        Presence::Enforced,
        Behaviour::SoftwareEcdh(other_scalar),
    );
    let locator = locator();
    let result = unlock_with_factor_ungated(
        &wrapped,
        None,
        FactorAccess::new(&other, &locator),
        RamPolicy::Checked,
        &|| {},
        &environment(PasswordRule::Optional, &gate),
    );
    assert_eq!(
        result.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
}

/// A no-password wrap cannot have its password changed: the inputs do not fit
/// its mode, and no factor is asked for.
#[test]
fn change_password_refuses_a_no_password_wrap_before_the_factor_call() {
    let gate = UpgradeGate::new();
    let (_, wrapped) = no_password_wrap(&gate);
    let source = ecdh(FactorKind::WindowsTpm, Presence::Enforced);
    let locator = locator();
    let old = Password::for_unlock("old").expect("password");
    let new = Password::for_set("a new long password").expect("password");
    let result = change_password_with_factor_ungated(
        &wrapped,
        &old,
        &new,
        FactorAccess::new(&source, &locator),
        &environment(PasswordRule::Optional, &gate),
    );
    assert_eq!(
        result.err(),
        Some(LocalProtectionError::InputsDoNotMatchMode)
    );
    assert_eq!(source.raw_calls(), 0);
}
