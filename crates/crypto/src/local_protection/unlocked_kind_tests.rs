// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-841 (security review SL-PS247, follow-up F1): the token of an
//! unlock names the wrap that opened and no other wrap, not even one of the
//! same kind under the same factor. The raise case (Argon2id) is
//! `a_raising_unlock_token_names_the_opened_and_the_raised_wrap_only` in the
//! tests of `local_protection`.
//!
//! Real HKDF-SHA-256 and AES-256-GCM throughout; the no-password mode has no
//! Argon2, so no memory lock is needed. The memory probe and the monotonic
//! clock are platform readings, not cryptography: fixed test values.

use std::sync::LazyLock;

use pigeon_platform::capability::Presence;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::engine::{self, Secrets};
use super::factor_modes::GatedFactor;
use super::mode::FactorKindId;
use super::{PasswordRule, UnlockEnvironment, UpgradeGate, WrappedRootKey};
use crate::kdf::{RamPolicy, UnlockBudget};

/// No memory reading: nothing to raise.
struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A clock that never moves; the no-password mode never reads it and no test of this
/// file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn desktop(gate: &UpgradeGate) -> UnlockEnvironment<'_> {
    UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &NoReading,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: crate::kdf::cost::KdfCost::PRODUCTION,
    }
}

/// A factor whose adapter reported "presence enforced".
fn factor(byte: u8) -> GatedFactor {
    GatedFactor::from_test_bytes([byte; 32], Presence::Enforced)
}

fn macos_se() -> FactorKindId {
    FactorKindId::from_byte(0x01).expect("a T0 kind")
}

/// Two key files of the same kind under the same factor: the token of an
/// unlock of the first names the first and not the second, although both
/// tokens carry the same kind id.
#[test]
fn a_token_names_the_wrap_that_opened_and_no_other_wrap_of_the_same_kind() {
    let gate = UpgradeGate::new();
    let desktop = desktop(&gate);
    let factor = factor(0x46);
    let secrets = Secrets::NoPassword { factor: &factor };
    let (_, opened) = engine::create(&secrets, macos_se(), &desktop).expect("desktop T0");
    let (_, other_file) = engine::create(&secrets, macos_se(), &desktop).expect("desktop T0");

    let token = engine::unlock(&opened, &secrets, RamPolicy::Checked, &desktop)
        .expect("the factor opens it")
        .kind();
    let other_token = engine::unlock(&other_file, &secrets, RamPolicy::Checked, &desktop)
        .expect("the factor opens it")
        .kind();

    assert_eq!(token.id(), other_token.id(), "same kind");
    assert!(token.names(&opened));
    assert!(
        !token.names(&other_file),
        "another key file of the same kind"
    );
    assert!(!other_token.names(&opened));
}

/// A token is bound to the exact stored bytes: the opened wrap with one bit of
/// its sealed root key flipped (still well-formed) is another wrap.
#[test]
fn a_token_does_not_name_an_edited_copy_of_the_wrap_that_opened() {
    let gate = UpgradeGate::new();
    let desktop = desktop(&gate);
    let factor = factor(0x47);
    let secrets = Secrets::NoPassword { factor: &factor };
    let (_, opened) = engine::create(&secrets, macos_se(), &desktop).expect("desktop T0");
    let token = engine::unlock(&opened, &secrets, RamPolicy::Checked, &desktop)
        .expect("the factor opens it")
        .kind();

    let mut bytes = opened.to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let edited = WrappedRootKey::from_bytes(&bytes).expect("still well-formed");

    assert!(!token.names(&edited));
}
