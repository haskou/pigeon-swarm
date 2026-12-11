// SPDX-License-Identifier: AGPL-3.0-only
//! Every (mode, kind) pair of the ADR 0008 section 2.9 table gives its level
//! and mode, from the token of a real unlock and from the header claim alike;
//! an edited kind byte changes only the claim and fails the unlock.
//!
//! Real HKDF-SHA-256, AES-256-GCM and Argon2id at the test cost of ADR 0002
//! section 2.3. The factor is a gated test factor of fixed bytes (the factor
//! port's output, not cryptography); the memory probe and the monotonic clock
//! are platform readings: fixed test values.

use std::sync::LazyLock;

use pigeon_platform::capability::Presence;
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::{ProtectionLevel, UnlockMode};
use crate::error::LocalProtectionError;
use crate::kdf::cost::test_cost;
use crate::kdf::{RamPolicy, UnlockBudget};
use crate::local_protection::engine::{self, Secrets};
use crate::local_protection::factor_modes::GatedFactor;
use crate::local_protection::mode::FactorKindId;
use crate::local_protection::{PasswordRule, UnlockEnvironment, UpgradeGate, WrappedRootKey};
use crate::password::Password;

/// Offset of the kind byte in every wrap (version, mode, kind, flags).
const KIND_OFFSET: usize = 2;

/// No memory reading: nothing to raise.
struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A clock that never moves: without a memory reading no unlock times itself.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

/// A desktop where the password is optional, at the test cost.
fn desktop(gate: &UpgradeGate) -> UnlockEnvironment<'_> {
    UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &NoReading,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: test_cost::policy(),
    }
}

/// A factor whose adapter reported "presence enforced" (only the no-password
/// mode reads the report).
fn factor(byte: u8) -> GatedFactor {
    GatedFactor::from_test_bytes([byte; 32], Presence::Enforced)
}

fn kind(byte: u8) -> FactorKindId {
    FactorKindId::from_byte(byte).expect("a kind of the table")
}

const PASSWORD: &str = "protection level words";

fn for_set() -> Password {
    Password::for_set(PASSWORD).expect("a valid test password")
}

fn for_unlock() -> Password {
    Password::for_unlock(PASSWORD).expect("a valid test password")
}

/// One accepted pair of the table: what the secrets of the creation and of
/// the unlock are, and the level and mode it must give.
#[derive(Clone, Copy, Debug)]
enum Pair {
    PasswordAndFactor(u8),
    NoPassword(u8),
    PasswordOnly,
}

impl Pair {
    const fn kind_byte(self) -> u8 {
        match self {
            Self::PasswordAndFactor(byte) | Self::NoPassword(byte) => byte,
            Self::PasswordOnly => 0x20,
        }
    }

    /// Creates a wrap of this pair, then unlocks it with the same inputs.
    fn create_and_unlock(
        self,
        environment: &UnlockEnvironment<'_>,
    ) -> (WrappedRootKey, super::Protection) {
        let (new_password, password, gated) = (for_set(), for_unlock(), factor(0x51));
        let (creating, opening) = match self {
            Self::PasswordAndFactor(_) => (
                Secrets::PasswordAndFactor {
                    password: &new_password,
                    factor: &gated,
                },
                Secrets::PasswordAndFactor {
                    password: &password,
                    factor: &gated,
                },
            ),
            Self::NoPassword(_) => (
                Secrets::NoPassword { factor: &gated },
                Secrets::NoPassword { factor: &gated },
            ),
            Self::PasswordOnly => (
                Secrets::PasswordOnly {
                    password: &new_password,
                },
                Secrets::PasswordOnly {
                    password: &password,
                },
            ),
        };
        let (_, wrapped) = engine::create(&creating, kind(self.kind_byte()), environment)
            .expect("a pair of the table");
        let unlocked = engine::unlock(&wrapped, &opening, RamPolicy::Checked, environment)
            .expect("its own inputs open it");
        (wrapped, unlocked.kind().protection())
    }
}

/// Every accepted pair of ADR 0008 section 2.9 and the level and mode of
/// section 2.3 it gives.
const TABLE: [(Pair, ProtectionLevel, UnlockMode); 9] = [
    (
        Pair::PasswordAndFactor(0x01),
        ProtectionLevel::Hardware,
        UnlockMode::Password,
    ),
    (
        Pair::PasswordAndFactor(0x02),
        ProtectionLevel::Hardware,
        UnlockMode::Password,
    ),
    (
        Pair::PasswordAndFactor(0x03),
        ProtectionLevel::Hardware,
        UnlockMode::Password,
    ),
    (
        Pair::PasswordAndFactor(0x04),
        ProtectionLevel::Hardware,
        UnlockMode::Password,
    ),
    (
        Pair::PasswordAndFactor(0x10),
        ProtectionLevel::SystemLogin,
        UnlockMode::Password,
    ),
    (
        Pair::NoPassword(0x01),
        ProtectionLevel::Hardware,
        UnlockMode::NoPassword,
    ),
    (
        Pair::NoPassword(0x02),
        ProtectionLevel::Hardware,
        UnlockMode::NoPassword,
    ),
    (
        Pair::NoPassword(0x03),
        ProtectionLevel::Hardware,
        UnlockMode::NoPassword,
    ),
    (
        Pair::PasswordOnly,
        ProtectionLevel::PasswordOnly,
        UnlockMode::Password,
    ),
];

#[test]
fn every_pair_of_the_table_unlocks_to_its_level_and_mode() {
    let gate = UpgradeGate::new();
    let environment = desktop(&gate);
    for (pair, level, mode) in TABLE {
        let (_, protection) = pair.create_and_unlock(&environment);
        assert_eq!(protection.level(), level, "{pair:?}");
        assert_eq!(protection.mode(), mode, "{pair:?}");
    }
}

#[test]
fn the_header_of_every_pair_of_the_table_claims_its_level_and_mode() {
    let gate = UpgradeGate::new();
    let environment = desktop(&gate);
    for (pair, level, mode) in TABLE {
        let (wrapped, _) = pair.create_and_unlock(&environment);
        let claimed = wrapped.claimed_protection();
        assert_eq!(claimed.level(), level, "{pair:?}");
        assert_eq!(claimed.mode(), mode, "{pair:?}");
    }
}

/// ADR 0008 section 2.9 rule 3: the kind byte of a T1 wrap edited to `0x01`
/// still reads, and its header then claims a hardware key; the unlock with the
/// same inputs fails the tag, so no token and no protection exist for it.
#[test]
fn an_edited_kind_byte_changes_the_claim_and_fails_the_unlock() {
    let gate = UpgradeGate::new();
    let environment = desktop(&gate);
    let (wrapped, _) = Pair::PasswordAndFactor(0x10).create_and_unlock(&environment);
    assert_eq!(
        wrapped.claimed_protection().level(),
        ProtectionLevel::SystemLogin
    );
    let mut bytes = wrapped.to_bytes();
    bytes[KIND_OFFSET] = 0x01;
    let edited =
        WrappedRootKey::from_bytes_with_cost(&bytes, test_cost::policy()).expect("well-formed");

    let claimed = edited.claimed_protection();
    assert_eq!(claimed.level(), ProtectionLevel::Hardware);
    assert_eq!(claimed.mode(), UnlockMode::Password);
    let (password, gated) = (for_unlock(), factor(0x51));
    let unlocked = engine::unlock(
        &edited,
        &Secrets::PasswordAndFactor {
            password: &password,
            factor: &gated,
        },
        RamPolicy::Checked,
        &environment,
    );
    assert!(matches!(
        unlocked,
        Err(LocalProtectionError::WrongPasswordOrFactor)
    ));
}

/// A kind byte outside the ADR 0008 section 2.8 table is refused by the strict
/// read, so no wrap and no claim exist for it.
#[test]
fn a_kind_outside_the_table_has_no_wrap_and_no_claim() {
    let gate = UpgradeGate::new();
    let environment = desktop(&gate);
    let (wrapped, _) = Pair::PasswordOnly.create_and_unlock(&environment);
    let mut bytes = wrapped.to_bytes();
    bytes[KIND_OFFSET] = 0x7f;
    assert!(matches!(
        WrappedRootKey::from_bytes_with_cost(&bytes, test_cost::policy()),
        Err(LocalProtectionError::Malformed)
    ));
}
