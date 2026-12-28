// SPDX-License-Identifier: AGPL-3.0-only
//! The writer and the reader refuse the no-password mode for the
//! pairs of ADR 0008 section 2.9 rule 1 (`linux-tpm`,
//! `windows-tpm-rsa` without the Windows Hello presence policy, any key whose
//! adapter does not report "presence enforced", the web and mobile), before
//! any factor, HKDF or AEAD work.
//!
//! Real HKDF-SHA-256 and AES-256-GCM throughout; the no-password mode has no
//! Argon2, so no memory lock is needed. The memory probe and the monotonic
//! clock are platform readings, not cryptography: fixed test values.

use std::sync::LazyLock;

use crate::mothers::doubles::UnknownMemory;
use pigeon_platform::capability::{NoPasswordCapability, PlatformClass, Presence};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::engine::{self, Secrets};
use super::factor_modes::GatedFactor;
use super::format::{KeySource, NONCE_LEN, SEALED_LEN, Wrap};
use super::mode::{FactorKindId, Mode};
use super::wrap_writer::{Parameters, wrap_key, write};
use super::{PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, WrappedRootKey, seal};
use crate::error::LocalProtectionError;
use crate::kdf::cost::KdfCost;
use crate::kdf::header::SALT_LEN;
use crate::kdf::{RamPolicy, UnlockBudget};

const NOT_ALLOWED: Option<LocalProtectionError> = Some(LocalProtectionError::ModeNotAllowed);

/// The hybrid kind, `macos-se-hybrid`.
const HYBRID: u8 = 0x05;

/// A clock that never moves; the no-password mode never reads it and no test of this
/// file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

/// The rule a caller on `class` passes: optional only where the platform
/// capability offers the no-password mode.
fn rule_on(class: PlatformClass) -> PasswordRule {
    match NoPasswordCapability::of(class) {
        NoPasswordCapability::PresenceEnforcedOnly => PasswordRule::Optional,
        NoPasswordCapability::Unavailable => PasswordRule::Mandatory,
    }
}

fn environment(rule: PasswordRule, gate: &UpgradeGate) -> UnlockEnvironment<'_> {
    UnlockEnvironment {
        password_rule: rule,
        // No memory reading: nothing to raise, and the web's answer.
        memory: &UnknownMemory,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: KdfCost::PRODUCTION,
    }
}

fn kind(byte: u8) -> FactorKindId {
    FactorKindId::from_byte(byte).expect("a kind of the table")
}

/// The factor of `bytes` as the gate would hand it over, with the presence
/// report of its adapter.
fn gated(bytes: [u8; 32], presence: Presence) -> GatedFactor {
    GatedFactor::from_test_bytes(bytes, presence)
}

fn no_password(factor: &GatedFactor) -> Secrets<'_> {
    Secrets::NoPassword { factor }
}

/// A no-password wrap the writer would refuse, sealed by hand with the real
/// wrap key of the factor (HKDF) and real AES-256-GCM, so its tag verifies:
/// only the gate stands between it and an unlock.
fn crafted_authentic_wrap(kind_byte: u8, factor: [u8; 32]) -> (RootKey, WrappedRootKey) {
    let root_key = RootKey::from_test_bytes([0x5a; 32]);
    let mut wrap = Wrap {
        mode: Mode::NoPassword,
        kind: kind(kind_byte),
        pinned: false,
        key_source: KeySource::NoPassword([0x11; SALT_LEN]),
        nonce: [0x22; NONCE_LEN],
        sealed: [0; SEALED_LEN],
    };
    let enforced = gated(factor, Presence::Enforced);
    let secrets = no_password(&enforced);
    let (key, _) = wrap_key(
        &wrap,
        &secrets,
        None,
        RamPolicy::Checked,
        None,
        KdfCost::PRODUCTION,
    )
    .expect("wrap key");
    wrap.sealed = seal::seal_root_key(&key, &wrap, &root_key).expect("seal");
    let opened = seal::open_root_key(&key, &wrap).expect("authentic");
    assert!(opened.same_as(&root_key), "the crafted wrap is authentic");
    let stored = WrappedRootKey(wrap).to_bytes();
    let read = WrappedRootKey::from_bytes(&stored).expect("well-formed on disk");
    (root_key, read)
}

/// ADR 0008 section 2.9 rule 1: `linux-tpm` never goes without a
/// password, even when its adapter claims "presence enforced".
#[test]
fn the_writer_refuses_no_password_with_linux_tpm() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = [0x04; 32];
    let secrets_factor = gated(factor, Presence::Enforced);
    let secrets = no_password(&secrets_factor);
    assert_eq!(
        engine::create(&secrets, kind(0x04), &desktop).err(),
        NOT_ALLOWED
    );
}

/// A well-formed, authentic no-password `linux-tpm` wrap (one an older
/// writer or an attacker could store) is refused by the reader, not opened.
#[test]
fn the_reader_refuses_a_crafted_authentic_linux_tpm_no_password_wrap() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = [0x44; 32];
    let (_, crafted) = crafted_authentic_wrap(0x04, factor);
    let secrets_factor = gated(factor, Presence::Enforced);
    let secrets = no_password(&secrets_factor);
    assert_eq!(
        engine::unlock(&crafted, &secrets, RamPolicy::Checked, &desktop).err(),
        NOT_ALLOWED
    );
}

/// A hybrid key never goes without a password, whatever its adapter reports:
/// the writer makes no such wrap.
#[test]
fn the_writer_refuses_no_password_with_a_hybrid_key_that_claims_presence() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = gated([0x05; 32], Presence::Enforced);
    assert_eq!(
        engine::create(&no_password(&factor), kind(HYBRID), &desktop).err(),
        NOT_ALLOWED
    );
}

/// The reader refuses an authentic one, sealed under the right factor.
#[test]
fn the_reader_refuses_a_crafted_authentic_hybrid_no_password_wrap() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let (_, crafted) = crafted_authentic_wrap(HYBRID, [0x55; 32]);
    let factor = gated([0x55; 32], Presence::Enforced);
    let secrets = no_password(&factor);
    assert_eq!(
        engine::unlock(&crafted, &secrets, RamPolicy::Checked, &desktop).err(),
        NOT_ALLOWED
    );
}

/// Positive control for the crafted blob: the same construction with
/// `windows-tpm` opens, so the refusal above is the gate and not the craft.
#[test]
fn a_crafted_windows_tpm_no_password_wrap_opens_with_presence_enforced() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = [0x45; 32];
    let (root_key, crafted) = crafted_authentic_wrap(0x02, factor);
    let secrets_factor = gated(factor, Presence::Enforced);
    let secrets = no_password(&secrets_factor);
    let unlocked = engine::unlock(&crafted, &secrets, RamPolicy::Checked, &desktop)
        .expect("an allowed pair opens");
    assert!(unlocked.into_parts_ungated().0.same_as(&root_key));
}

/// The reader's gate runs before the AEAD: a kind byte edited to `0x04` is
/// refused as a mode, not as a failed tag (`WrongPasswordOrFactor`).
#[test]
fn the_reader_refuses_an_edited_linux_tpm_kind_before_the_tag_is_checked() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = [0x46; 32];
    let secrets_factor = gated(factor, Presence::Enforced);
    let secrets = no_password(&secrets_factor);
    let (_, wrapped) = engine::create(&secrets, kind(0x02), &desktop).expect("windows-tpm");
    let mut bytes = wrapped.to_bytes();
    bytes[2] = 0x04;
    let edited = WrappedRootKey::from_bytes(&bytes).expect("still well-formed");
    assert_eq!(
        engine::unlock(&edited, &secrets, RamPolicy::Checked, &desktop).err(),
        NOT_ALLOWED
    );
}

/// ADR 0008 section 2.9 rule 1: `windows-tpm-rsa` goes without a
/// password only when its key carries the Windows Hello presence policy.
#[test]
fn the_writer_refuses_windows_tpm_rsa_without_the_hello_presence_policy() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = [0x03; 32];
    let without_policy_factor = gated(factor, Presence::NotEnforced);
    let without_policy = no_password(&without_policy_factor);
    assert_eq!(
        engine::create(&without_policy, kind(0x03), &desktop).err(),
        NOT_ALLOWED
    );
    let with_policy_factor = gated(factor, Presence::Enforced);
    let with_policy = no_password(&with_policy_factor);
    assert!(engine::create(&with_policy, kind(0x03), &desktop).is_ok());
}

/// The reader asks for the same report: a `windows-tpm-rsa` no-password wrap
/// (authentic, crafted with the right factor) does not open when the adapter
/// does not report the Hello policy, and opens when it does.
#[test]
fn the_reader_refuses_windows_tpm_rsa_without_the_hello_presence_policy() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = [0x33; 32];
    let (root_key, crafted) = crafted_authentic_wrap(0x03, factor);
    let without_policy_factor = gated(factor, Presence::NotEnforced);
    let without_policy = no_password(&without_policy_factor);
    assert_eq!(
        engine::unlock(&crafted, &without_policy, RamPolicy::Checked, &desktop).err(),
        NOT_ALLOWED
    );
    let with_policy_factor = gated(factor, Presence::Enforced);
    let with_policy = no_password(&with_policy_factor);
    let unlocked = engine::unlock(&crafted, &with_policy, RamPolicy::Checked, &desktop)
        .expect("the Hello policy is reported");
    assert!(unlocked.into_parts_ungated().0.same_as(&root_key));
}

/// ADR 0008 section 2.5 D3: every no-password kind needs "presence enforced"
/// from its adapter, on write and on read.
#[test]
fn every_kind_needs_presence_enforced_to_go_without_a_password() {
    let gate = UpgradeGate::new();
    let desktop = environment(rule_on(PlatformClass::Desktop), &gate);
    let factor = [0x12; 32];
    let not_enforced_factor = gated(factor, Presence::NotEnforced);
    let not_enforced = no_password(&not_enforced_factor);
    for byte in [0x02, 0x03, 0x04, 0x05] {
        assert_eq!(
            engine::create(&not_enforced, kind(byte), &desktop).err(),
            NOT_ALLOWED,
            "write {byte:#04x}"
        );
        let (_, crafted) = crafted_authentic_wrap(byte, factor);
        assert_eq!(
            engine::unlock(&crafted, &not_enforced, RamPolicy::Checked, &desktop).err(),
            NOT_ALLOWED,
            "read {byte:#04x}"
        );
    }
}

/// ADR 0008 section 2.9 rule 1: no no-password mode on the web or on mobile
/// (platform capability). The writer cannot make one and the reader does not
/// open an authentic one, for every hardware kind.
#[test]
fn web_and_mobile_writers_and_readers_refuse_no_password() {
    let factor = [0x21; 32];
    let secrets_factor = gated(factor, Presence::Enforced);
    let secrets = no_password(&secrets_factor);
    for class in [PlatformClass::Web, PlatformClass::Mobile] {
        let gate = UpgradeGate::new();
        let platform = environment(rule_on(class), &gate);
        for byte in [0x02, 0x03, 0x04, 0x05] {
            assert_eq!(
                engine::create(&secrets, kind(byte), &platform).err(),
                NOT_ALLOWED,
                "{class:?} write {byte:#04x}"
            );
            let (_, crafted) = crafted_authentic_wrap(byte, factor);
            assert_eq!(
                engine::unlock(&crafted, &secrets, RamPolicy::Checked, &platform).err(),
                NOT_ALLOWED,
                "{class:?} read {byte:#04x}"
            );
        }
    }
}

/// The writer and the reader consult this build's own platform capability:
/// the conditions the engine builds carry it whatever rule the caller passes.
#[test]
fn the_engine_takes_the_capability_from_the_platform_not_the_caller() {
    let gate = UpgradeGate::new();
    let factor = [0x13; 32];
    let secrets_factor = gated(factor, Presence::Enforced);
    let secrets = no_password(&secrets_factor);
    for rule in [PasswordRule::Optional, PasswordRule::Mandatory] {
        let conditions = engine::no_password_conditions(&environment(rule, &gate), &secrets);
        assert_eq!(conditions.capability, NoPasswordCapability::CURRENT);
        assert_eq!(conditions.rule, rule);
        assert_eq!(conditions.presence, Presence::Enforced);
    }
}

/// Defence in depth: `write` checks the pair
/// itself, so a caller that skipped the gate still cannot seal a refused
/// no-password wrap. Called directly, with no gate before it.
#[test]
fn write_refuses_a_pair_the_gate_refuses_when_called_directly() {
    let root_key = RootKey::from_test_bytes([0x5a; 32]);
    let refused = [
        (0x04, Presence::Enforced, PasswordRule::Optional),
        (0x02, Presence::NotEnforced, PasswordRule::Optional),
        (0x10, Presence::Enforced, PasswordRule::Optional),
        (0x02, Presence::Enforced, PasswordRule::Mandatory),
        (HYBRID, Presence::Enforced, PasswordRule::Optional),
    ];
    for (byte, presence, rule) in refused {
        let factor = gated([0x61; 32], presence);
        let parameters = Parameters {
            mode: Mode::NoPassword,
            kind: kind(byte),
            memory_kib: 0,
            pinned: false,
        };
        assert_eq!(
            write(
                &root_key,
                parameters,
                rule,
                &no_password(&factor),
                None,
                None,
                KdfCost::PRODUCTION,
            )
            .err(),
            NOT_ALLOWED,
            "{byte:#04x} {presence:?} {rule:?}"
        );
    }
}

/// Positive control for the test above: the allowed pair is sealed by the
/// same direct call, so the refusals are the gate inside `write`.
#[test]
fn write_seals_an_allowed_pair_when_called_directly() {
    let root_key = RootKey::from_test_bytes([0x5a; 32]);
    let factor = gated([0x61; 32], Presence::Enforced);
    let parameters = Parameters {
        mode: Mode::NoPassword,
        kind: kind(0x02),
        memory_kib: 0,
        pinned: false,
    };
    let (wrapped, elapsed) = write(
        &root_key,
        parameters,
        PasswordRule::Optional,
        &no_password(&factor),
        None,
        None,
        KdfCost::PRODUCTION,
    )
    .expect("an allowed pair");
    assert!(elapsed.is_none());
    assert_eq!(wrapped.factor_kind_id(), 0x02);
}
