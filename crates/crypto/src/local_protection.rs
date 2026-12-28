// SPDX-License-Identifier: AGPL-3.0-only
//! Local key protection (spec section 3.3): a random 256-bit [`RootKey`],
//! wrapped with AES-256-GCM under a key from the password (Argon2id, ADR 0002)
//! and the keystore factor (ADR 0008). Every write draws a fresh salt and
//! nonce, checks that the wrap opens again, and returns the [`WrappedRootKey`]
//! for `pigeon-store` to store atomically; nothing here touches a disk. Tier T2
//! runs here, the factor modes in [`factor_modes`]. Rules: the (mode, kind)
//! pair is checked before any Argon2, factor, HKDF or AEAD work, on write and
//! read (ADR 0008 section 2.9 rule 1), and no-password mode is refused on web,
//! mobile, `linux-tpm` and without enforced presence; mode, kind and `pinned`
//! are in the AAD, `pinned` used only after the tag; unlock raises `m` at most
//! once per [`UpgradeGate`], never lowers it, and a failed raise is no unlock
//! failure (ADR 0002 section 2.5); re-wraps and raises use
//! [`RamPolicy::Checked`] (section 2.4 rule (d)); every re-wrap opens the
//! current wrap first, in the same call. Notes: ADR 0002 section 2.12.2,
//! `local_protection.rs`.
// Module-wide: clippy refuses lint attributes on a `use` item (`useless_attribute`);
// `tests/it/public_inventory.rs` fails on any `pub use` that `public_items.txt` does not list.
#![expect(
    clippy::pub_use,
    reason = "`PasswordRule` and `MonotonicClock` live in pigeon-platform and keep their \
              public paths here; `public_items.txt` lists the re-exports"
)]

pub mod database_key;
#[cfg(test)]
mod device_key_hedge_tests;
pub mod device_key_wrap;
mod engine;
pub mod factor_modes;
mod format;
pub mod hedge_key;
mod key_material;
pub mod mailbox_key_wrap;
mod mode;
#[cfg(test)]
mod no_password_gate_tests;
pub mod prekey_wrap;
pub mod protection;
pub mod record_tag;
pub(crate) mod seal;
pub mod seed_wrap;
#[cfg(test)]
mod unlocked_kind_tests;
#[cfg(test)]
mod wrap_table_tests;
#[cfg(test)]
pub(crate) mod wrap_versioning_tests;
mod wrap_writer;

use std::sync::atomic::{AtomicBool, Ordering};

use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::memory::MemoryProbe;
use zeroize::ZeroizeOnDrop;

use self::engine::{Secrets, Target};
use self::format::Wrap;
use self::key_material::{RootKeyBlock, SeedHedge};
use self::protection::{ClaimedProtection, Protection};
use crate::clock::Clock;
use crate::error::LocalProtectionError;
use crate::kdf::cost::KdfCost;
use crate::kdf::{RamPolicy, UnlockBudget};
use crate::password::Password;
use crate::random::process_context::{Counted, PROCESS};
use crate::seed::Seed;

/// The platform capability of ADR 0002 section 2.6 (`password_optional`). It lives in
/// `pigeon-platform` next to its adapter (`PasswordRule::CURRENT`) and keeps its public path
/// here, as `crate::clock::Clock` does (ADR 0004 section 4). The writer and the reader also
/// consult the platform capability `NoPasswordCapability::CURRENT` themselves (ADR 0008
/// section 2.9 rule 1).
pub use pigeon_platform::capability::PasswordRule;
/// The monotonic time port, in `pigeon-platform` next to its adapter `SuspendCountingClock`.
pub use pigeon_platform::monotonic::MonotonicClock;

/// "At most one raise attempt per process start" (ADR 0002 section 2.5 rule
/// 1). The process creates one at start-up and passes it to every unlock.
#[derive(Debug, Default)]
pub struct UpgradeGate(AtomicBool);

impl UpgradeGate {
    /// A gate that has not been used.
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Takes the one attempt; `false` if it was already taken.
    fn take(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }

    /// Whether the attempt was already taken.
    fn is_taken(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// What every operation needs from the platform and the configuration.
pub struct UnlockEnvironment<'a> {
    /// The platform capability of ADR 0002 section 2.6.
    pub password_rule: PasswordRule,
    /// The memory port of `pigeon-platform` (ADR 0002 sections 2.4, 2.5).
    pub memory: &'a dyn MemoryProbe,
    /// Monotonic time for the raise policy.
    pub clock: &'a dyn MonotonicClock,
    /// The unlock time budget of the configuration file.
    pub budget: UnlockBudget,
    /// The process's one raise attempt.
    pub upgrade_gate: &'a UpgradeGate,
    /// The Argon2id cost policy every read, write, raise and derivation of
    /// this environment uses: [`KdfCost::PRODUCTION`], the only value a
    /// product build can name; only test code selects the gated test cost
    /// (ADR 0002 section 2.3, amendment 2026-11-10).
    pub kdf_cost: KdfCost,
}

/// The 256-bit root key (spec §3.3). A secret type: zeroized on drop, no
/// `Debug`, `Display`, `Clone`, `Serialize` or bytes getter; it only leaves
/// this crate sealed in a [`WrappedRootKey`].
pub struct RootKey(RootKeyBlock);

impl ZeroizeOnDrop for RootKey {}

/// A wrapped root key: the stored form (spec §3.3). Not secret; it is the
/// ciphertext and its parameters, validated on read (exact length, known
/// version, mode, kind and flags, KDF header inside the ADR 0002 window).
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedRootKey(Wrap);

impl WrappedRootKey {
    /// The largest encoding (password modes), the read limit of a caller.
    pub const MAX_LEN: usize = format::PASSWORD_WRAP_LEN;

    /// Reads a stored wrap; nothing is derived.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] for a format version
    /// outside the reader's window (ADR 0012 row V4),
    /// [`LocalProtectionError::Malformed`], or [`LocalProtectionError::Kdf`]
    /// for a KDF header outside the window.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        Wrap::decode(bytes).map(Self)
    }

    /// Reads a stored wrap with the KDF header window of `cost`; nothing is
    /// derived. With [`KdfCost::PRODUCTION`] it is [`WrappedRootKey::from_bytes`].
    ///
    /// # Errors
    ///
    /// As [`WrappedRootKey::from_bytes`], with the header window of `cost`.
    pub fn from_bytes_with_cost(bytes: &[u8], cost: KdfCost) -> Result<Self, LocalProtectionError> {
        Wrap::decode_with_cost(bytes, cost).map(Self)
    }

    /// The canonical bytes to store.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.encode()
    }

    /// The factor kind id of ADR 0008 section 2.8 named by this wrap (`0x20`
    /// for password only). Read from the cleartext to pick the locator file
    /// (ADR 0008 section 2.10); it is authenticated only by a later unlock.
    #[must_use]
    pub const fn factor_kind_id(&self) -> u8 {
        self.0.kind.byte()
    }

    /// The protection this wrap's cleartext header claims, read before any
    /// unlock. Unauthenticated: it only labels the unlock screen (ADR 0008
    /// section 2.9); only [`UnlockedKind::protection`] says what opened.
    #[must_use]
    pub const fn claimed_protection(&self) -> ClaimedProtection {
        ClaimedProtection::of_header(&self.0)
    }
}

/// Whether the factor kind id `kind_id` of ADR 0008 section 2.8 has a locator
/// file (section 2.10): `true` for the T0 kinds and T1, `false` for `none`
/// (`0x20`) and for every byte outside the table. The one table of the kind
/// ids is this crate's; `pigeon-store` asks it instead of keeping a copy.
#[must_use]
pub const fn factor_kind_has_locator(kind_id: u8) -> bool {
    match mode::FactorKindId::from_byte(kind_id) {
        Some(kind) => kind.has_locator(),
        None => false,
    }
}

/// Whether the factor kind id `kind_id` is `none` (`0x20`, tier T2, ADR 0008
/// section 2.8): password only, no factor and no locator. `false` for every
/// other byte, in the table or not.
#[must_use]
pub const fn factor_kind_is_none(kind_id: u8) -> bool {
    match mode::FactorKindId::from_byte(kind_id) {
        Some(kind) => kind.is_none(),
        None => false,
    }
}

/// The result of an unlock: the root key, and a raised wrap when the
/// parameters were raised (ADR 0002 section 2.5). The caller stores the raised
/// wrap atomically; if that fails, the old wrap still opens.
pub struct Unlocked {
    root_key: RootKey,
    raised: Option<WrappedRootKey>,
    kind: UnlockedKind,
}

impl Unlocked {
    /// The root key and the raised wrap, if any.
    #[must_use]
    pub fn into_parts(self, _charter: &KeyProtectionCharter) -> (RootKey, Option<WrappedRootKey>) {
        self.into_parts_ungated()
    }

    /// [`Self::into_parts`] without the charter, for the code of this crate and its unit tests.
    #[must_use]
    pub(crate) fn into_parts_ungated(self) -> (RootKey, Option<WrappedRootKey>) {
        (self.root_key, self.raised)
    }

    /// The token of this unlock: its kind, its opened and raised wraps.
    #[must_use]
    pub const fn kind(&self) -> UnlockedKind {
        self.kind
    }
}

/// The token of an unlock whose tag verified in this process: the factor kind (covered by the AAD,
/// ADR 0008 section 2.9), bound to the wrap that opened and to the wrap this unlock raised, if any.
/// Only [`Unlocked::kind`] makes one, so `pigeon-store` removes the other kinds' locators (section
/// 2.10) only after an unlock of the key file on disk: never for a kind a caller names, nor for
/// another key file of that kind. Not a secret: the wraps are stored in the clear (the root key
/// inside is sealed), so comparing them needs no constant-time equality.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnlockedKind {
    /// The wrap whose tag verified.
    opened: Wrap,
    /// The wrap this unlock raised, which the caller stores in its place.
    raised: Option<Wrap>,
}

impl UnlockedKind {
    /// The kind byte of ADR 0008 section 2.8.
    #[must_use]
    pub const fn id(self) -> u8 {
        self.opened.kind.byte()
    }

    /// Whether `wrapped` is the wrap this unlock opened or raised. The strict
    /// decode of [`WrappedRootKey::from_bytes`] gives one encoding per wrap,
    /// so equal fields mean equal stored bytes.
    #[must_use]
    pub fn names(&self, wrapped: &WrappedRootKey) -> bool {
        wrapped.0 == self.opened || self.raised == Some(wrapped.0)
    }

    /// The protection of the wrap whose tag verified in this unlock; a raised
    /// wrap keeps its mode and kind.
    #[must_use]
    pub const fn protection(self) -> Protection {
        Protection::of_verified(&self.opened)
    }
}

/// Creates a new root key protected by `password` alone (tier T2, ADR 0008
/// section 2.3), at the spec floor (256 MiB, t = 3, p = 4).
///
/// The root key made here is **not hedged**: it is 32 bytes from the OS
/// generator only (ADR 0013 section 3.4). Whenever the account's seed is in
/// memory (account creation, restore from the seed, linking after
/// provisioning), callers use [`create_password_only_with_seed`] instead, so
/// the root key survives a weak generator. This function is for the case
/// where no seed is available.
///
/// # Errors
///
/// [`LocalProtectionError::PasswordNotForSet`] for a password not built by
/// [`Password::for_set`], [`LocalProtectionError::Kdf`] (a retryable memory
/// error included) or [`LocalProtectionError::Internal`]. A generator failure
/// aborts the process instead (ADR 0013 section 3.6).
pub fn create_password_only(
    password: &Password,
    environment: &UnlockEnvironment<'_>,
    _charter: &KeyProtectionCharter,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    create_password_only_ungated(password, environment)
}

/// [`create_password_only`] without the charter, for the code of this crate and its unit tests.
pub(crate) fn create_password_only_ungated(
    password: &Password,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    engine::create_with(
        &Secrets::PasswordOnly { password },
        engine::kind_none(),
        None,
        environment,
    )
}

/// As [`create_password_only`], when the account's seed is in memory
/// (account creation, restore, linking after provisioning): the root key is
/// then hedged with the seed (ADR 0013 section 3.2, row 3), so it stays
/// unpredictable to anyone without the seed even if the generator is weak.
/// Also returns the [`Protection`] of the new wrap, which the writer sealed
/// and opened again in this call.
///
/// The hedge carries the process context of rows 26 and 27 (the process start
/// time, read once from `clock`, then a counter of root keys): two root keys
/// made from one seed, in one process or after a restart, never repeat when
/// the generator repeats `R`, so a second profile of the account (a linking
/// retry, a re-link, a recovery after a wipe) gets its own root key and `HK`.
///
/// # Errors
///
/// As [`create_password_only`]; a clock that reads before 1970 on the first
/// hedged value of the process gives [`LocalProtectionError::Internal`].
pub fn create_password_only_with_seed(
    password: &Password,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
    _charter: &KeyProtectionCharter,
) -> Result<(RootKey, WrappedRootKey, Protection), LocalProtectionError> {
    create_password_only_with_seed_ungated(password, seed, clock, environment)
}

/// [`create_password_only_with_seed`] without the charter, for the code of this crate and its unit tests.
pub(crate) fn create_password_only_with_seed_ungated(
    password: &Password,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey, Protection), LocalProtectionError> {
    let context = PROCESS
        .next_context(Counted::RootKey, clock)
        .map_err(|_| LocalProtectionError::Internal)?;
    let (root_key, wrapped) = engine::create_with(
        &Secrets::PasswordOnly { password },
        engine::kind_none(),
        Some(SeedHedge { seed, context }),
        environment,
    )?;
    let protection = Protection::of_verified(&wrapped.0);
    Ok((root_key, wrapped, protection))
}

/// The free-memory check of a creation (ADR 0002 section 2.4.1 step 2) alone,
/// at the `m` a new root key is wrapped with under `environment`, run before a
/// new seed is shown. It reads the memory probe once: no allocation, no
/// Argon2, no password. A creation still runs its own check and its fallible
/// allocation; this one only lets the user learn of a shortfall early.
///
/// # Errors
///
/// [`LocalProtectionError::Kdf`] with [`crate::kdf::KdfError::NotEnoughMemory`]
/// (the needed and the available bytes) when the reading is known and below
/// what a creation needs; an unknown reading passes.
pub fn check_memory_for_new_wrap(
    environment: &UnlockEnvironment<'_>,
) -> Result<(), LocalProtectionError> {
    environment
        .kdf_cost
        .check_memory_for_new_wrap(engine::Carried::NEW.memory_kib, environment.memory.read())
        .map_err(LocalProtectionError::Kdf)
}

/// Unlocks a password-only wrap and raises its parameters when the machine
/// allows it.
///
/// `ram` is [`RamPolicy::Checked`] except right after the user chose "Try
/// anyway" on a [`crate::kdf::KdfError::NotEnoughMemory`] (ADR 0002
/// section 2.4). `raise_starts` is called once, after the root key was
/// unwrapped and only when a raise is planned, right before its derivation:
/// it gets nothing and returns nothing, so a caller can say that a raise runs
/// and cannot stop it (ADR 0002 section 2.5). It runs on the thread of the
/// unlock, which waits for it, so it should return at once; a panic of it is
/// caught and ignored, and the raise goes on.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] for a wrong password,
/// [`LocalProtectionError::ModeNotAllowed`] or
/// [`LocalProtectionError::InputsDoNotMatchMode`] for a wrap of another mode,
/// and [`LocalProtectionError::Kdf`].
pub fn unlock_password_only(
    wrapped: &WrappedRootKey,
    password: &Password,
    ram: RamPolicy,
    raise_starts: &dyn Fn(),
    environment: &UnlockEnvironment<'_>,
    _charter: &KeyProtectionCharter,
) -> Result<Unlocked, LocalProtectionError> {
    unlock_password_only_ungated(wrapped, password, ram, raise_starts, environment)
}

/// [`unlock_password_only`] without the charter, for the code of this crate and its unit tests.
pub(crate) fn unlock_password_only_ungated(
    wrapped: &WrappedRootKey,
    password: &Password,
    ram: RamPolicy,
    raise_starts: &dyn Fn(),
    environment: &UnlockEnvironment<'_>,
) -> Result<Unlocked, LocalProtectionError> {
    engine::unlock_noticing(
        wrapped,
        &Secrets::PasswordOnly { password },
        ram,
        raise_starts,
        environment,
    )
}

/// [`unlock_password_only`] for the tests of other crates, which need a root
/// key and may not call the product function (`pigeon-store` bans it at zero
/// sites, ADR 0028 section 2.5.2). Test-only.
///
/// # Errors
///
/// As [`unlock_password_only`].
#[cfg(any(test, feature = "test-support"))]
pub fn unlock_password_only_for_tests(
    wrapped: &WrappedRootKey,
    password: &Password,
    ram: RamPolicy,
    environment: &UnlockEnvironment<'_>,
) -> Result<Unlocked, LocalProtectionError> {
    unlock_password_only_ungated(wrapped, password, ram, &|| {}, environment)
}

/// [`create_password_only`] for the tests of other crates, which need a root
/// key and cannot make the key protection charter that the product function
/// takes (ADR 0004 section 13.3). Test-only.
///
/// # Errors
///
/// As [`create_password_only`].
#[cfg(any(test, feature = "test-support"))]
pub fn create_password_only_for_tests(
    password: &Password,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    create_password_only_ungated(password, environment)
}

/// Changes the password of a password-only wrap: opens `current` with
/// `old_password`, then re-wraps the same root key under `new_password` with
/// a fresh salt and nonce, the current `m` and the authenticated `pinned` flag
/// (ADR 0002 section 2.7). The root key, and so the database key, does not
/// change; nothing is written by this function.
///
/// # Errors
///
/// [`LocalProtectionError::PasswordNotForSet`] when `new_password` was not
/// built by [`Password::for_set`] (checked before any derivation),
/// [`LocalProtectionError::WrongPasswordOrFactor`] for a wrong old password,
/// [`LocalProtectionError::ModeNotAllowed`] or
/// [`LocalProtectionError::InputsDoNotMatchMode`] when `current` is not a
/// password-only wrap (a no-password wrap is refused by the mode gate before
/// the inputs are compared, ADR 0008 section 2.9 rule 1), and
/// [`LocalProtectionError::Kdf`].
pub fn change_password(
    current: &WrappedRootKey,
    old_password: &Password,
    new_password: &Password,
    environment: &UnlockEnvironment<'_>,
    _charter: &KeyProtectionCharter,
) -> Result<WrappedRootKey, LocalProtectionError> {
    change_password_ungated(current, old_password, new_password, environment)
}

/// [`change_password`] without the charter, for the code of this crate and its unit tests.
pub(crate) fn change_password_ungated(
    current: &WrappedRootKey,
    old_password: &Password,
    new_password: &Password,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let proving = Secrets::PasswordOnly {
        password: old_password,
    };
    let new_secrets = Secrets::PasswordOnly {
        password: new_password,
    };
    new_secrets.require_new_password()?;
    engine::rewrap_password(
        current,
        &proving,
        &new_secrets,
        Target::Current,
        environment,
    )
}

/// "Reduce memory use" (ADR 0002 section 2.5): an explicit user action that
/// opens `current` with `password` and re-wraps it at the spec floor with
/// `pinned` set, so no later unlock raises again until [`strengthen_now`].
///
/// # Errors
///
/// As [`change_password`].
pub fn reduce_memory_use(
    current: &WrappedRootKey,
    password: &Password,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let secrets = Secrets::PasswordOnly { password };
    engine::rewrap_password(
        current,
        &secrets,
        &secrets,
        Target::FloorPinned,
        environment,
    )
}

/// "Strengthen now" (ADR 0002 section 2.5): opens `current` with `password`,
/// clears `pinned` and runs the raise policy once, measured on the re-wrap it
/// performs.
///
/// # Errors
///
/// As [`change_password`].
pub fn strengthen_now(
    current: &WrappedRootKey,
    password: &Password,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let secrets = Secrets::PasswordOnly { password };
    engine::strengthen(current, &secrets, environment)
}

#[cfg(test)]
mod tests {
    //! Behaviour of the root-key wrap with real Argon2id, HKDF and AES-256-GCM.
    //!
    //! Every derivation here is the real 256 MiB (or raised) Argon2id; the tests
    //! hold `exclusive_memory_lock` so that no two run at once. The memory probe
    //! and the monotonic clock are test doubles: they are platform readings, not
    //! cryptography, and fixed values make the raise policy deterministic.
    //!
    //! A test whose subject is not the writer opens a frozen v1 wrap
    //! (`wrap_versioning_tests`, real Argon2id derived once when the vector was
    //! written) instead of deriving a wrap of its own; the writer tests (header,
    //! round trip, seeded creation, T1 set-up) derive theirs.

    use std::cell::Cell;
    use std::time::Duration;

    use pigeon_platform::capability::Presence;
    use pigeon_platform::memory::MemInfo;
    use pigeon_platform::monotonic::ManualMonotonicClock;

    use super::engine::{self, Secrets};
    use super::factor_modes::GatedFactor;
    use super::format::Wrap;
    use super::hedge_key::HedgeKey;
    use super::mode::FactorKindId;
    use super::wrap_versioning_tests::{
        FROZEN_FACTOR, PASSWORD as FROZEN_PASSWORD, frozen_password_and_factor,
        frozen_password_only,
    };
    use super::*;
    use crate::kdf::KdfError;
    use crate::mothers::doubles::{FixedMemory, ScriptedMemory, UnknownMemory};
    use crate::random::HedgeDomain;
    use crate::random::process_context::{Counted, ProcessContext};
    use crate::test_support::exclusive_memory_lock;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    fn plenty(total: u64) -> MemInfo {
        MemInfo {
            available: 64 * GIB,
            total,
        }
    }

    fn environment<'a>(
        rule: PasswordRule,
        memory: &'a dyn MemoryProbe,
        clock: &'a dyn MonotonicClock,
        gate: &'a UpgradeGate,
    ) -> UnlockEnvironment<'a> {
        UnlockEnvironment {
            password_rule: rule,
            memory,
            clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: gate,
            kdf_cost: KdfCost::PRODUCTION,
        }
    }

    fn password(text: &str) -> Password {
        Password::for_set(text).expect("a valid test password")
    }

    /// A factor whose adapter reported "presence enforced" (only the
    /// no-password mode reads the report).
    fn factor(byte: u8) -> GatedFactor {
        GatedFactor::from_test_bytes([byte; 32], Presence::Enforced)
    }

    /// The factor of the frozen password-and-factor wrap.
    fn frozen_factor() -> GatedFactor {
        GatedFactor::from_test_bytes(FROZEN_FACTOR, Presence::Enforced)
    }

    fn windows_tpm() -> FactorKindId {
        FactorKindId::from_byte(0x02).expect("a T0 kind")
    }

    /// `m` in KiB of a password-mode wrap, read from its bytes (offset 4 + 2).
    fn memory_kib(wrapped: &WrappedRootKey) -> u32 {
        let bytes = wrapped.to_bytes();
        u32::from_le_bytes(bytes[6..10].try_into().expect("4 bytes"))
    }

    fn is_pinned(wrapped: &WrappedRootKey) -> bool {
        wrapped.to_bytes()[3] & 1 == 1
    }

    /// With a password set, unlock needs the password and the factor, and a wrong factor fails.
    #[test]
    fn unlock_requires_the_password_and_the_factor_when_a_password_is_set() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (password, right, wrong) = (
            password("correct horse battery staple"),
            factor(0x21),
            factor(0x22),
        );
        let secrets = Secrets::PasswordAndFactor {
            password: &password,
            factor: &right,
        };
        let (root_key, wrapped) =
            engine::create(&secrets, windows_tpm(), &environment).expect("create");

        let unlocked = engine::unlock(&wrapped, &secrets, RamPolicy::Checked, &environment)
            .expect("both right");
        assert!(unlocked.into_parts_ungated().0.same_as(&root_key));

        let wrong_factor = Secrets::PasswordAndFactor {
            password: &password,
            factor: &wrong,
        };
        assert_eq!(
            engine::unlock(&wrapped, &wrong_factor, RamPolicy::Checked, &environment).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
        let typo = password_for_unlock("correct horse battery staplE");
        let wrong_password = Secrets::PasswordAndFactor {
            password: &typo,
            factor: &right,
        };
        assert_eq!(
            engine::unlock(&wrapped, &wrong_password, RamPolicy::Checked, &environment).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
        // The password alone, or the factor alone, is not even tried.
        for alone in [
            Secrets::PasswordOnly {
                password: &password,
            },
            Secrets::NoPassword { factor: &right },
        ] {
            assert_eq!(
                engine::unlock(&wrapped, &alone, RamPolicy::Checked, &environment).err(),
                Some(LocalProtectionError::InputsDoNotMatchMode)
            );
        }
    }

    fn password_for_unlock(text: &str) -> Password {
        Password::for_unlock(text).expect("a valid test password")
    }

    #[test]
    fn a_password_only_wrap_opens_with_its_password_and_nothing_else() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Mandatory, &probe, &clock, &gate);
        let (root_key, wrapped) =
            create_password_only_ungated(&password("only me and nobody else"), &environment)
                .expect("create");
        let reread = WrappedRootKey::from_bytes(&wrapped.to_bytes()).expect("round trip");

        let unlocked = unlock_password_only_ungated(
            &reread,
            &password_for_unlock("only me and nobody else"),
            RamPolicy::Checked,
            &|| {},
            &environment,
        )
        .expect("right password");
        assert!(unlocked.into_parts_ungated().0.same_as(&root_key));
        assert_eq!(
            unlock_password_only_ungated(
                &reread,
                &password_for_unlock("only you and nobody else"),
                RamPolicy::Checked,
                &|| {},
                &environment
            )
            .err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
    }

    /// The header of a new wrap carries at least 256 MiB and t = 3.
    #[test]
    fn a_new_wrap_carries_the_floor_parameters_in_its_header() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (_, wrapped) =
            create_password_only_ungated(&password("a password at the floor"), &environment)
                .expect("create");
        let bytes = wrapped.to_bytes();
        assert_eq!(bytes[4], 1, "alg Argon2id over NFKC");
        assert_eq!(bytes[5], 0x13, "Argon2 version");
        assert_eq!(memory_kib(&wrapped), 262_144, "256 MiB");
        assert_eq!(&bytes[10..14], &3_u32.to_le_bytes(), "t = 3");
        assert_eq!(&bytes[14..18], &4_u32.to_le_bytes(), "p = 4");
        assert!(!is_pinned(&wrapped));
    }

    /// Unlock raises `m` when the machine allows it, the raised wrap opens to the same root key,
    /// and the process raises at most once. The raise notice is called once, for the raise
    /// only, after the gate was taken; a refused unlock on the same machine never calls it.
    #[test]
    fn unlock_raises_the_parameters_once_when_the_machine_allows_it() {
        let _lock = exclusive_memory_lock();
        // total / 8 = 320 MiB caps the raise; 100 ms per derivation fits the budget.
        let (probe, clock, gate) = (
            FixedMemory(plenty(2560 * MIB)),
            ManualMonotonicClock::stepping(Duration::from_millis(100)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (root_key, wrapped) = frozen_password_only();
        let notices = Cell::new(0_u32);
        let raise_starts = || {
            assert!(
                gate.is_taken(),
                "the notice comes after the plan took the gate"
            );
            notices.set(notices.get() + 1);
        };

        let refused = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock("not the frozen password"),
            RamPolicy::Checked,
            &raise_starts,
            &environment,
        );
        assert_eq!(
            refused.err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
        assert_eq!(notices.get(), 0, "a refused unlock tells of no raise");

        let (unlocked_key, raised) = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &raise_starts,
            &environment,
        )
        .expect("unlock")
        .into_parts_ungated();
        assert!(unlocked_key.same_as(&root_key));
        assert_eq!(notices.get(), 1, "one notice for the one raise");
        let raised = raised.expect("the machine allows 320 MiB");
        assert_eq!(memory_kib(&raised), 320 * 1024);
        assert_ne!(
            raised.to_bytes()[18..34],
            wrapped.to_bytes()[18..34],
            "a fresh salt"
        );

        // The raised wrap opens to the same key; the gate is taken, so no second raise.
        let (again, second_raise) = unlock_password_only_ungated(
            &raised,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &raise_starts,
            &environment,
        )
        .expect("the raised wrap opens")
        .into_parts_ungated();
        assert!(again.same_as(&root_key));
        assert!(second_raise.is_none(), "one attempt per process");
        assert_eq!(notices.get(), 1, "no raise, no second notice");
    }

    /// `check_memory_for_new_wrap` under `cost`, with `memory` as the reading.
    fn new_wrap_check(cost: KdfCost, memory: &dyn MemoryProbe) -> Result<(), LocalProtectionError> {
        let (clock, gate) = (ManualMonotonicClock::stopped(), UpgradeGate::new());
        let mut environment = environment(PasswordRule::Optional, memory, &clock, &gate);
        environment.kdf_cost = cost;
        check_memory_for_new_wrap(&environment)
    }

    fn reading(available: u64) -> FixedMemory {
        FixedMemory(MemInfo {
            available,
            total: 64 * GIB,
        })
    }

    /// The first-run check refuses one byte below what a creation needs (the
    /// floor matrix plus 256 MiB of headroom in the product, the test matrix
    /// plus the headroom at the test cost) with both sizes, passes at it, and
    /// passes an unknown reading. Nothing is allocated.
    #[test]
    fn the_memory_check_of_a_new_wrap_refuses_below_the_need_of_a_creation_only() {
        for (cost, needed) in [
            (KdfCost::PRODUCTION, 512 * MIB),
            (crate::kdf::cost::test_cost::policy(), 272 * MIB),
        ] {
            assert_eq!(
                new_wrap_check(cost, &reading(needed - 1)),
                Err(LocalProtectionError::Kdf(KdfError::NotEnoughMemory {
                    needed,
                    available: needed - 1,
                }))
            );
            assert_eq!(new_wrap_check(cost, &reading(needed)), Ok(()));
            assert_eq!(new_wrap_check(cost, &UnknownMemory), Ok(()));
        }
    }

    /// For the same reading, the first-run check refuses exactly when the
    /// creation does, with the same error: the two cannot drift apart.
    #[test]
    fn the_memory_check_of_a_new_wrap_refuses_exactly_when_a_creation_does() {
        let cost = crate::kdf::cost::test_cost::policy();
        for available in [100 * MIB, 272 * MIB - 1, 272 * MIB, 2 * GIB] {
            let memory = reading(available);
            let (clock, gate) = (ManualMonotonicClock::stopped(), UpgradeGate::new());
            let mut creating = environment(PasswordRule::Optional, &memory, &clock, &gate);
            creating.kdf_cost = cost;

            let created =
                create_password_only_ungated(&password(FROZEN_PASSWORD), &creating).map(|_| ());

            assert_eq!(new_wrap_check(cost, &memory), created, "{available}");
        }
    }

    /// A notice that panics does not end the unlock or stop the raise: the panic is
    /// caught where the raise starts, and the raised wrap still comes back.
    #[test]
    fn a_raise_notice_that_panics_neither_fails_the_unlock_nor_stops_the_raise() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            FixedMemory(plenty(2560 * MIB)),
            ManualMonotonicClock::stepping(Duration::from_millis(100)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (root_key, wrapped) = frozen_password_only();
        let notices = Cell::new(0_u32);

        let (key, raised) = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &|| {
                notices.set(notices.get() + 1);
                panic!("a notice of the caller that fails");
            },
            &environment,
        )
        .expect("the panic of the notice is not an unlock failure")
        .into_parts_ungated();

        assert_eq!(notices.get(), 1, "the notice was called");
        assert!(key.same_as(&root_key));
        let raised = raised.expect("the raise went on after the notice panicked");
        assert_eq!(memory_kib(&raised), 320 * 1024);
        assert!(gate.is_taken());
    }

    #[test]
    fn no_raise_without_a_reading_and_a_failed_second_reading_is_not_an_unlock_failure() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(100)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (root_key, wrapped) = frozen_password_only();
        let notices = Cell::new(0_u32);
        let raise_starts = || notices.set(notices.get() + 1);
        let (key, raised) = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &raise_starts,
            &environment,
        )
        .expect("unlock")
        .into_parts_ungated();
        assert!(key.same_as(&root_key));
        assert!(
            raised.is_none(),
            "unknown memory never raises (fail closed)"
        );
        assert!(!gate.is_taken(), "no attempt was made");

        // First reading allows a raise, the re-read right before it does not.
        let probe = ScriptedMemory::answering(&[Some(plenty(8 * GIB)), None]);
        let environment = super::UnlockEnvironment {
            memory: &probe,
            ..environment
        };
        let (key, raised) = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &raise_starts,
            &environment,
        )
        .expect("still unlocks")
        .into_parts_ungated();
        assert!(key.same_as(&root_key));
        assert!(raised.is_none());
        assert!(gate.is_taken(), "the one attempt was used");
        assert_eq!(notices.get(), 0, "no raise was planned on either reading");
    }

    /// ADR 0002 section 2.5: "Reduce memory use" pins the floor, no unlock raises a
    /// pinned wrap, and "Strengthen now" clears the pin and raises once.
    #[test]
    fn raised_parameters_cannot_lock_the_user_out() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            FixedMemory(plenty(2560 * MIB)),
            ManualMonotonicClock::stepping(Duration::from_millis(100)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let secret = password(FROZEN_PASSWORD);
        let (root_key, created) = frozen_password_only();
        let raised = strengthen_now(&created, &secret, &environment).expect("strengthen");
        assert_eq!(memory_kib(&raised), 320 * 1024);

        let floor = reduce_memory_use(&raised, &secret, &environment).expect("floor");
        assert_eq!(memory_kib(&floor), 262_144);
        assert!(is_pinned(&floor));
        let fresh_gate = UpgradeGate::new();
        let environment = super::UnlockEnvironment {
            upgrade_gate: &fresh_gate,
            ..environment
        };
        let notices = Cell::new(0_u32);
        let (key, raise) = unlock_password_only_ungated(
            &floor,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &|| notices.set(notices.get() + 1),
            &environment,
        )
        .expect("unlock")
        .into_parts_ungated();
        assert!(key.same_as(&root_key));
        assert!(raise.is_none(), "a pinned wrap is never raised");
        assert_eq!(notices.get(), 0, "and tells of no raise");
        assert!(!fresh_gate.is_taken());

        // A password change keeps the pin.
        let changed = change_password_ungated(
            &floor,
            &password_for_unlock(FROZEN_PASSWORD),
            &password("a new pin that is long enough"),
            &environment,
        )
        .expect("change");
        assert!(is_pinned(&changed));
        let strengthened = strengthen_now(
            &changed,
            &password_for_unlock("a new pin that is long enough"),
            &environment,
        )
        .expect("strengthen");
        assert!(!is_pinned(&strengthened));
        assert_eq!(memory_kib(&strengthened), 320 * 1024);
    }

    /// Changing the password re-wraps the same root key; nothing else changes, and the old wrap
    /// is not touched.
    #[test]
    fn changing_the_password_only_rewraps_the_root_key() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (root_key, old) = frozen_password_only();
        let old_bytes = old.to_bytes();

        let new = change_password_ungated(
            &old,
            &password_for_unlock(FROZEN_PASSWORD),
            &password("a new long password"),
            &environment,
        )
        .expect("change");
        let new_bytes = new.to_bytes();
        assert_eq!(
            new_bytes[..4],
            old_bytes[..4],
            "same format, mode, kind and flags"
        );
        assert_eq!(memory_kib(&new), memory_kib(&old), "same parameters");
        assert_ne!(new_bytes[18..34], old_bytes[18..34], "a fresh Argon2 salt");
        assert_ne!(new_bytes[34..46], old_bytes[34..46], "a fresh nonce");
        assert_eq!(old.to_bytes(), old_bytes, "the old wrap is unchanged");
        assert_eq!(
            change_password_ungated(
                &old,
                &password_for_unlock("not the old one"),
                &password("a new long password"),
                &environment
            )
            .err(),
            Some(LocalProtectionError::WrongPasswordOrFactor),
            "a re-wrap first proves the old password"
        );

        let (key, _) = unlock_password_only_ungated(
            &new,
            &password_for_unlock("a new long password"),
            RamPolicy::Checked,
            &|| {},
            &environment,
        )
        .expect("the new password opens the new wrap")
        .into_parts_ungated();
        assert!(key.same_as(&root_key), "the root key did not change");
        assert_eq!(
            unlock_password_only_ungated(
                &new,
                &password_for_unlock(FROZEN_PASSWORD),
                RamPolicy::Checked,
                &|| {},
                &environment
            )
            .err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
    }

    /// ADR 0002 section 2.4: the memory check is advisory; "Try anyway" proceeds.
    #[test]
    fn not_enough_memory_is_retryable_and_try_anyway_proceeds() {
        let _lock = exclusive_memory_lock();
        let (none, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &none, &clock, &gate);
        let (root_key, wrapped) = frozen_password_only();

        let low = FixedMemory(MemInfo {
            available: 100 * MIB,
            total: 8 * GIB,
        });
        let environment = super::UnlockEnvironment {
            memory: &low,
            ..environment
        };
        let refused = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &|| {},
            &environment,
        )
        .err()
        .expect("advisory refusal");
        let LocalProtectionError::Kdf(kdf) = refused else {
            panic!("a KDF error, got {refused:?}");
        };
        assert!(matches!(kdf, KdfError::NotEnoughMemory { .. }));
        assert!(kdf.is_retryable());
        let (key, _) = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Proceed,
            &|| {},
            &environment,
        )
        .expect("try anyway")
        .into_parts_ungated();
        assert!(key.same_as(&root_key));
        // A write never proceeds on its own.
        assert!(matches!(
            create_password_only_ungated(&password("a password at low memory"), &environment).err(),
            Some(LocalProtectionError::Kdf(KdfError::NotEnoughMemory { .. }))
        ));
    }

    /// The mode, the kind, the flags and the header are authenticated: an edit
    /// that stays well-formed fails the tag.
    #[test]
    fn edited_mode_kind_pinned_or_header_fails_the_tag() {
        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (password, factor) = (password_for_unlock(FROZEN_PASSWORD), frozen_factor());
        let secrets = Secrets::PasswordAndFactor {
            password: &password,
            factor: &factor,
        };
        let (_, wrapped) = frozen_password_and_factor();
        let bytes = wrapped.to_bytes();
        let edits: [(usize, u8); 3] = [(2, 0x04), (3, 0x01), (6, 0x00)];
        for (offset, value) in edits {
            let mut edited = bytes.clone();
            edited[offset] = value;
            if offset == 6 {
                // m = 320 MiB instead of 256 MiB: still inside the window.
                edited[6..10].copy_from_slice(&(320_u32 * 1024).to_le_bytes());
            }
            let edited = WrappedRootKey::from_bytes(&edited).expect("still well-formed");
            assert_eq!(
                engine::unlock(&edited, &secrets, RamPolicy::Checked, &environment).err(),
                Some(LocalProtectionError::WrongPasswordOrFactor),
                "edit at {offset}"
            );
        }
    }

    /// An unlock reports the kind of the wrap that opened, for
    /// each of two kinds (so the kind is read from the wrap, not a constant).
    /// No-password T0 wraps run no Argon2, so this test is fast.
    #[test]
    fn an_unlock_reports_the_kind_of_the_wrap_that_opened() {
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let factor = factor(0x45);
        let secrets = Secrets::NoPassword { factor: &factor };
        for byte in [0x02, 0x03] {
            let kind = FactorKindId::from_byte(byte).expect("a T0 kind");
            let (_, wrapped) = engine::create(&secrets, kind, &desktop).expect("desktop T0");
            let unlocked = engine::unlock(&wrapped, &secrets, RamPolicy::Checked, &desktop)
                .expect("the factor opens it");
            assert_eq!(unlocked.kind().id(), byte);
            assert_eq!(unlocked.kind().id(), wrapped.factor_kind_id());
        }
    }

    /// The token of a raising unlock names both the wrap that
    /// opened (the raised write may fail) and the raised wrap (the caller
    /// stores it first), and not another key file of the same kind under the
    /// same password. The tests without Argon2 are in `unlocked_kind_tests`.
    #[test]
    fn a_raising_unlock_token_names_the_opened_and_the_raised_wrap_only() {
        let _lock = exclusive_memory_lock();
        // total / 8 = 320 MiB caps the raise; 100 ms per derivation fits the budget.
        let (probe, clock, gate) = (
            FixedMemory(plenty(2560 * MIB)),
            ManualMonotonicClock::stepping(Duration::from_millis(100)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let (_, opened) = frozen_password_only();
        let (_, other_file) =
            create_password_only_ungated(&password(FROZEN_PASSWORD), &environment).expect("create");

        let unlocked = unlock_password_only_ungated(
            &opened,
            &password_for_unlock(FROZEN_PASSWORD),
            RamPolicy::Checked,
            &|| {},
            &environment,
        )
        .expect("unlock");
        let token = unlocked.kind();
        let raised = unlocked
            .into_parts_ungated()
            .1
            .expect("the machine allows 320 MiB");

        assert!(token.names(&opened), "the wrap that opened");
        assert!(token.names(&raised), "the raised wrap");
        assert!(
            !token.names(&other_file),
            "another key file of the same kind"
        );
    }

    /// ADR 0002 section 2.6 and ADR 0008 section 2.9: a web reader refuses a
    /// no-password wrap before any factor, HKDF or AEAD work; a web writer cannot
    /// produce one; T1 and T2 never go without a password.
    #[test]
    fn a_no_password_wrap_is_desktop_and_hardware_only() {
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let web = environment(PasswordRule::Mandatory, &probe, &clock, &gate);
        let factor = factor(0x44);
        let secrets = Secrets::NoPassword { factor: &factor };
        let (root_key, wrapped) =
            engine::create(&secrets, windows_tpm(), &desktop).expect("desktop T0");
        let (key, raised) = engine::unlock(&wrapped, &secrets, RamPolicy::Checked, &desktop)
            .expect("the factor alone opens it")
            .into_parts_ungated();
        assert!(key.same_as(&root_key));
        assert!(raised.is_none(), "nothing to raise without Argon2");

        let not_allowed = Some(LocalProtectionError::ModeNotAllowed);
        assert_eq!(
            engine::unlock(&wrapped, &secrets, RamPolicy::Checked, &web).err(),
            not_allowed
        );
        // Refused before the inputs are even looked at: mismatching inputs give
        // the same answer, not `InputsDoNotMatchMode`.
        let some_password = password("an unused long password");
        let mismatched = Secrets::PasswordOnly {
            password: &some_password,
        };
        assert_eq!(
            engine::unlock(&wrapped, &mismatched, RamPolicy::Checked, &web).err(),
            not_allowed
        );
        assert_eq!(
            engine::create(&secrets, windows_tpm(), &web).err(),
            not_allowed
        );
        for kind in [0x10, 0x20] {
            let kind = FactorKindId::from_byte(kind).expect("a kind");
            assert_eq!(engine::create(&secrets, kind, &desktop).err(), not_allowed);
        }
    }

    /// ADR 0002 section 2.6: every no-password wrap has its own HKDF salt, so two
    /// wraps of one factor never share a key.
    #[test]
    fn two_no_password_wraps_never_share_a_key() {
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let factor = factor(0x55);
        let secrets = Secrets::NoPassword { factor: &factor };
        let (_, first) = engine::create(&secrets, windows_tpm(), &desktop).expect("first");
        let (_, second) = engine::create(&secrets, windows_tpm(), &desktop).expect("second");
        let (first, second) = (first.to_bytes(), second.to_bytes());
        assert_ne!(first[4..20], second[4..20], "different salts");
        // The second wrap's body under the first wrap's salt does not open.
        let mut swapped = second.clone();
        swapped[4..20].copy_from_slice(&first[4..20]);
        let swapped = WrappedRootKey::from_bytes(&swapped).expect("well-formed");
        assert_eq!(
            engine::unlock(&swapped, &secrets, RamPolicy::Checked, &desktop).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
    }

    #[test]
    fn a_wrap_of_another_mode_is_refused_by_the_password_only_entry_points() {
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let factor = factor(0x66);
        let (_, wrapped) = engine::create(
            &Secrets::NoPassword { factor: &factor },
            windows_tpm(),
            &desktop,
        )
        .expect("create");
        let some_password = password("an unused long password");
        // A password carries no "presence enforced" report, so the gate refuses the no-password
        // wrap before the inputs are compared (ADR 0008 section 2.9 rule 1).
        assert_eq!(
            unlock_password_only_ungated(
                &wrapped,
                &some_password,
                RamPolicy::Checked,
                &|| {},
                &desktop
            )
            .err(),
            Some(LocalProtectionError::ModeNotAllowed)
        );
        assert_eq!(
            change_password_ungated(&wrapped, &some_password, &some_password, &desktop).err(),
            Some(LocalProtectionError::ModeNotAllowed)
        );
    }

    #[test]
    fn the_wrapped_form_round_trips_and_bounds_its_length() {
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let factor = factor(0x77);
        let (_, wrapped) = engine::create(
            &Secrets::NoPassword { factor: &factor },
            windows_tpm(),
            &desktop,
        )
        .expect("create");
        let bytes = wrapped.to_bytes();
        assert!(bytes.len() <= WrappedRootKey::MAX_LEN);
        assert!(WrappedRootKey::from_bytes(&bytes) == Ok(wrapped));
        assert_eq!(Wrap::decode(&bytes).map(|wrap| wrap.encode()), Ok(bytes));
        assert_eq!(WrappedRootKey::MAX_LEN, 94);
    }

    /// A new wrap is never written under a
    /// password that skipped the set-time checks. Refused before any
    /// derivation, so no memory lock is needed.
    #[test]
    fn creation_and_password_change_refuse_a_password_built_for_unlock() {
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let unchecked = password_for_unlock("pass\u{0378}word");
        assert_eq!(
            create_password_only_ungated(&unchecked, &environment).err(),
            Some(LocalProtectionError::PasswordNotForSet)
        );
        let factor = factor(0x12);
        let with_factor = Secrets::PasswordAndFactor {
            password: &unchecked,
            factor: &factor,
        };
        assert_eq!(
            engine::create(&with_factor, windows_tpm(), &environment).err(),
            Some(LocalProtectionError::PasswordNotForSet)
        );
        // A structurally valid password-only wrap: the refusal comes first.
        let mut bytes = vec![1, 0x03, 0x20, 0, 1, 0x13];
        bytes.extend_from_slice(&262_144_u32.to_le_bytes());
        bytes.extend_from_slice(&3_u32.to_le_bytes());
        bytes.extend_from_slice(&4_u32.to_le_bytes());
        bytes.extend_from_slice(&[0; 16 + 12 + 48]);
        let current = WrappedRootKey::from_bytes(&bytes).expect("well-formed");
        assert_eq!(
            change_password_ungated(
                &current,
                &password_for_unlock("old"),
                &unchecked,
                &environment
            )
            .err(),
            Some(LocalProtectionError::PasswordNotForSet)
        );
    }

    /// ADR 0013 rows 5 and 6, wiring: with a planted `R`, the salt of a new
    /// wrap is the hedged derivation over `HK` and the preamble, and its nonce
    /// the one over `HK`, the root key and the wrap's full AAD.
    #[test]
    fn a_new_wrap_takes_its_salt_and_nonce_from_the_hedged_derivation() {
        use crate::random::HedgeDomain;
        use crate::random::tests::{derive_with, with_planted_r};
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let factor = factor(0x31);
        let secrets = Secrets::NoPassword { factor: &factor };
        let r = [0x5c_u8; 32];
        let (root_key, wrapped) =
            with_planted_r(r, || engine::create(&secrets, windows_tpm(), &desktop))
                .expect("create");
        let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
        let bytes = wrapped.to_bytes();
        let preamble: [u8; 4] = bytes[..4].try_into().expect("4");
        let salt: [u8; 16] = derive_with(
            &r,
            HedgeDomain::WrapSalt,
            hedge_key.test_bytes(),
            &[],
            &[&preamble],
        );
        assert_eq!(&bytes[4..20], &salt);
        let aad = [&bytes[4..20], &preamble[..]].concat();
        let nonce: [u8; 12] = derive_with(
            &r,
            HedgeDomain::WrapNonce,
            hedge_key.test_bytes(),
            root_key.test_bytes(),
            &[&aad],
        );
        assert_eq!(&bytes[20..32], &nonce);
        // The wrap still opens: the hedged values are the ones sealed under.
        let (opened, _) = engine::unlock(&wrapped, &secrets, RamPolicy::Checked, &desktop)
            .expect("unlock")
            .into_parts_ungated();
        assert!(opened.same_as(&root_key));
    }

    /// ADR 0013 rows 7 and 8, wiring: the database key and its nonce.
    #[test]
    fn the_database_key_and_its_nonce_come_from_the_hedged_derivation() {
        use crate::random::HedgeDomain;
        use crate::random::tests::{derive_with, with_planted_r};
        let root_key = RootKey::generate(None);
        let r = [0x3a_u8; 32];
        let (key, wrapped) =
            with_planted_r(r, || database_key::create_database_key(&root_key)).expect("create");
        let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
        let expected_key: [u8; 32] = derive_with(
            &r,
            HedgeDomain::DatabaseKey,
            hedge_key.test_bytes(),
            &[],
            &[&[1]],
        );
        let mut statement = String::new();
        key.with_sqlcipher_key_statement(|text| {
            statement.push_str(text);
            Ok::<(), LocalProtectionError>(())
        })
        .expect("statement");
        let hex = expected_key.iter().fold(String::new(), |mut text, byte| {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02X}");
            text
        });
        assert_eq!(&statement[16..80], hex);
        let aad = [b"pigeon.store.sqlcipher.v1".as_slice(), &[1]].concat();
        let nonce: [u8; 12] = derive_with(
            &r,
            HedgeDomain::DatabaseKeyNonce,
            hedge_key.test_bytes(),
            &expected_key,
            &[&aad],
        );
        assert_eq!(&wrapped.to_bytes()[1..13], &nonce);
    }

    /// ADR 0013 section 3.2 at the wrap level: under a constant generator,
    /// two wraps of different root keys still get different nonces (their
    /// `HK` and plaintext differ), and both open.
    #[test]
    fn a_constant_generator_still_gives_distinct_wrap_nonces() {
        use crate::random::tests::with_planted_r;
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let factor = factor(0x32);
        let secrets = Secrets::NoPassword { factor: &factor };
        let (first, second) = with_planted_r([0x77; 32], || {
            (
                engine::create(&secrets, windows_tpm(), &desktop).expect("first"),
                engine::create(&secrets, windows_tpm(), &desktop).expect("second"),
            )
        });
        assert_ne!(first.1.to_bytes()[20..32], second.1.to_bytes()[20..32]);
        for (root_key, wrapped) in [first, second] {
            let (opened, _) = engine::unlock(&wrapped, &secrets, RamPolicy::Checked, &desktop)
                .expect("unlock")
                .into_parts_ungated();
            assert!(opened.same_as(&root_key));
        }
    }

    /// The seed test input of `tests/vectors/hedge_kat.txt` (row `root-key`).
    const KAT_SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

    /// The process context of the `root-key` row: start 1792800000123 ms,
    /// counter 5.
    fn kat_context() -> ProcessContext {
        ProcessContext::from_parts(1_792_800_000_123, 5)
    }

    /// Wiring of the seed path: with a planted `R`, `create_with(…, Some(hedge), …)` makes the
    /// root key `derive(R, pigeon.random.root-key.v1, seed, context)`, the OpenSSL known answer
    /// (ADR 0013 row 3 with the process context).
    #[test]
    fn create_with_a_seed_hedges_the_root_key_with_it_and_the_context() {
        use crate::random::tests::{counting, kat, root_key_with, with_planted_r};
        let seed = Seed::from_provisioning(KAT_SEED).expect("canonical");
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let desktop = environment(PasswordRule::Optional, &probe, &clock, &gate);
        let factor = factor(0x34);
        let secrets = Secrets::NoPassword { factor: &factor };
        let r = counting::<32>(0xa0);
        let context = kat_context();
        let (root_key, wrapped) = with_planted_r(r, || {
            engine::create_with(
                &secrets,
                windows_tpm(),
                Some(SeedHedge {
                    seed: &seed,
                    context,
                }),
                &desktop,
            )
        })
        .expect("create");
        let expected = root_key_with(&r, KAT_SEED, &context.to_bytes());
        assert_eq!(expected, kat::<32>("root-key"));
        assert!(root_key.same_as(&RootKey::from_test_bytes(expected)));
        let (opened, _) = engine::unlock(&wrapped, &secrets, RamPolicy::Checked, &desktop)
            .expect("unlock")
            .into_parts_ungated();
        assert!(opened.same_as(&root_key));

        // Without a seed the root key is the OS draw, not the derivation.
        let (unhedged, _) = with_planted_r(r, || engine::create(&secrets, windows_tpm(), &desktop))
            .expect("create");
        assert!(!unhedged.same_as(&root_key));
    }

    /// Under a constant `R` and one seed, two root keys
    /// of one process differ (the counter), and two processes that started at
    /// different times differ (the start time).
    #[test]
    fn a_constant_r_and_one_seed_still_give_distinct_root_keys() {
        use crate::clock::tests::clock_at_millis;
        use crate::random::process_context::ProcessState;
        use crate::random::tests::with_planted_r;
        let seed = Seed::from_provisioning(KAT_SEED).expect("canonical");
        let make = |state: &ProcessState, start: u64| {
            let context = state
                .next_context(Counted::RootKey, &clock_at_millis(start))
                .expect("context");
            RootKey::generate(Some(SeedHedge {
                seed: &seed,
                context,
            }))
        };
        let (first, second, restarted) = with_planted_r([0x42; 32], || {
            let state = ProcessState::new();
            let restarted_state = ProcessState::new();
            (
                make(&state, 1_000),
                make(&state, 1_000),
                make(&restarted_state, 2_000),
            )
        });
        assert!(!first.same_as(&second), "same process, next counter");
        assert!(
            !first.same_as(&restarted),
            "another start time, same counter"
        );
        assert!(!second.same_as(&restarted));
    }

    /// The public entry point takes the same path (real Argon2id at 256 MiB):
    /// the root key is the hedge over the seed and a context, never the
    /// empty-context value, and a second call gives another key.
    #[test]
    fn create_password_only_with_seed_hedges_the_root_key_with_the_seed() {
        use crate::clock::tests::clock_at_millis;
        use crate::random::tests::{counting, root_key_with, with_planted_r};
        let _lock = exclusive_memory_lock();
        let seed = Seed::from_provisioning(KAT_SEED).expect("canonical");
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Mandatory, &probe, &clock, &gate);
        let wall_clock = clock_at_millis(1_792_800_000_123);
        let r = counting::<32>(0xa0);
        let (root_key, wrapped, created) = with_planted_r(r, || {
            create_password_only_with_seed_ungated(
                &password("a seeded long password"),
                &seed,
                &wall_clock,
                &environment,
            )
        })
        .expect("create");
        let zero_context = root_key_with(&r, KAT_SEED, &[0; 16]);
        assert!(
            !root_key.same_as(&RootKey::from_test_bytes(zero_context)),
            "the root key is no longer the value of an all-zero context (AUD-CRY L5)"
        );
        let unlocked = unlock_password_only_ungated(
            &wrapped,
            &password_for_unlock("a seeded long password"),
            RamPolicy::Checked,
            &|| {},
            &environment,
        )
        .expect("unlock");
        assert_eq!(created, unlocked.kind().protection());
        assert_eq!(created.level(), protection::ProtectionLevel::PasswordOnly);
        assert_eq!(created.mode(), protection::UnlockMode::Password);
        let (opened, _) = unlocked.into_parts_ungated();
        assert!(opened.same_as(&root_key));
    }

    /// The T1 adapter of the factor-mode tests: it returns the ADR 0008
    /// section 2.11 stored value `80 81 .. 9f` (or `start ..` for another).
    fn keychain(start: u8) -> crate::factor::test_source::TestSource {
        use crate::factor::test_source::{Behaviour, TestSource};
        use pigeon_platform::keystore::FactorKind;
        let stored = (0..32).map(|offset| start.wrapping_add(offset)).collect();
        TestSource::new(
            FactorKind::OsKeychain,
            Presence::NotEnforced,
            Behaviour::Fixed(stored),
        )
    }

    /// Tier T1 (`os-keychain`) through the public entry points, with the
    /// real Argon2id. The store is the counting
    /// `T1TestStore`: it stands in for the OS credential store, not for
    /// cryptography.
    mod os_keychain {
        use factor_modes::os_keychain::create_with_os_keychain_ungated;
        use factor_modes::{
            FactorAccess, change_password_with_factor_ungated, unlock_with_factor_ungated,
        };
        use pigeon_platform::keystore::KeyLocator;

        use super::*;
        use crate::clock::tests::clock_at_millis;
        use crate::factor::test_source::{StoreBehaviour, T1TestStore};
        use crate::random::tests::{counting, derive_with, with_planted_r};

        /// Sets T1 up through `store` with `typed` (a password built for a new wrap),
        /// with an attempt recorded under a held lock of its own. The set-up hands back the very
        /// attempt it was given, its name byte-equal
        /// (`the_set_up_returns_the_recorded_attempt_it_was_given`).
        fn set_up_os_keychain(
            store: &T1TestStore,
            typed: &str,
            environment: &UnlockEnvironment<'_>,
        ) -> (RootKey, WrappedRootKey, KeyLocator) {
            let (_directory, mut lock) = T1TestStore::held_lock();
            let attempt = pigeon_platform::keystore::RecordedAttempt::for_tests(
                &mut lock,
                T1TestStore::recorded_name(),
            );
            let (root_key, wrapped, created, returned) = create_with_os_keychain_ungated(
                &password(typed),
                store,
                attempt,
                &Seed::from_provisioning(KAT_SEED).expect("canonical"),
                &clock_at_millis(1_792_800_000_123),
                environment,
            )
            .expect("set-up");
            assert_eq!(created.level(), protection::ProtectionLevel::SystemLogin);
            assert_eq!(created.mode(), protection::UnlockMode::Password);
            assert_eq!(
                returned.locator().bytes(),
                T1TestStore::recorded_name().bytes(),
                "the set-up returns the recorded attempt it was given"
            );
            (root_key, wrapped, returned.locator().clone())
        }

        /// ADR 0013 row 20: the set-up makes the root key first and stores a value hedged with the
        /// `HK` of that root key and the process context of the row 20 domain, never the derivation
        /// with an empty context; the exact derivation, with a process state of the test's own, is
        /// `os_keychain::tests::the_t1_value_is_row_20_with_the_process_context` (this one goes
        /// through the product's process state, whose counter a test does not know). The store is
        /// asked to create once and read back twice (ADR 0008 section 2.8 rule 2), and the wrap
        /// opens with the password and the stored value.
        #[test]
        fn t1_stores_the_hedged_value_of_the_new_root_key_and_the_wrap_opens_with_it() {
            let _lock = exclusive_memory_lock();
            let (probe, clock, gate) = (
                UnknownMemory,
                ManualMonotonicClock::stepping(Duration::from_millis(1)),
                UpgradeGate::new(),
            );
            let environment = environment(PasswordRule::Mandatory, &probe, &clock, &gate);
            let store = T1TestStore::new(StoreBehaviour::Keep);
            let r = counting::<32>(0xa0);
            let (root_key, wrapped, locator) = with_planted_r(r, || {
                set_up_os_keychain(&store, "a t1 set-up password", &environment)
            });

            let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
            let zero_context: [u8; 32] = derive_with(
                &r,
                HedgeDomain::OsKeychainValue,
                hedge_key.test_bytes(),
                &[],
                &[&[0; 16]],
            );
            let stored = store.stored().expect("an item");
            assert_ne!(stored, zero_context, "the row 20 context is not all zero");
            assert_eq!(
                (
                    store.create_calls(),
                    store.load_calls(),
                    store.remove_calls()
                ),
                (1, 2, 0),
                "stored once, read back twice, kept"
            );
            assert_eq!(wrapped.factor_kind_id(), 0x10);
            assert_eq!(locator.bytes(), T1TestStore::ITEM_NAME);

            let unlocked = unlock_with_factor_ungated(
                &wrapped,
                Some(&password_for_unlock("a t1 set-up password")),
                FactorAccess::new(&store, &locator),
                RamPolicy::Checked,
                &|| {},
                &environment,
            )
            .expect("unlock");
            let opened_protection = unlocked.kind().protection();
            assert_eq!(
                opened_protection.level(),
                protection::ProtectionLevel::SystemLogin
            );
            assert_eq!(opened_protection.mode(), protection::UnlockMode::Password);
            let (opened, _) = unlocked.into_parts_ungated();
            assert!(opened.same_as(&root_key));
        }

        /// Over the T1 set-up, a T1 wrap is unlocked and its password changed through the store;
        /// the old password, and another stored value, do not open it.
        #[test]
        fn a_t1_wrap_is_rewrapped_through_the_store_and_another_value_does_not_open_it() {
            let _lock = exclusive_memory_lock();
            let (probe, clock, gate) = (
                UnknownMemory,
                ManualMonotonicClock::stepping(Duration::from_millis(1)),
                UpgradeGate::new(),
            );
            let environment = environment(PasswordRule::Mandatory, &probe, &clock, &gate);
            let store = T1TestStore::new(StoreBehaviour::Keep);
            let (root_key, wrapped, locator) =
                set_up_os_keychain(&store, "a long password with a factor", &environment);
            let access = FactorAccess::new(&store, &locator);
            let typed = password_for_unlock("a long password with a factor");

            let changed = change_password_with_factor_ungated(
                &wrapped,
                &typed,
                &password("a changed password"),
                access,
                &environment,
            )
            .expect("change");
            let (reopened, _) = unlock_with_factor_ungated(
                &changed,
                Some(&password_for_unlock("a changed password")),
                access,
                RamPolicy::Checked,
                &|| {},
                &environment,
            )
            .expect("the new password opens")
            .into_parts_ungated();
            assert!(reopened.same_as(&root_key));
            assert_eq!(
                unlock_with_factor_ungated(
                    &changed,
                    Some(&typed),
                    access,
                    RamPolicy::Checked,
                    &|| {},
                    &environment
                )
                .err(),
                Some(LocalProtectionError::WrongPasswordOrFactor)
            );
            let other = keychain(0x81);
            assert_eq!(
                unlock_with_factor_ungated(
                    &wrapped,
                    Some(&typed),
                    FactorAccess::new(&other, &locator),
                    RamPolicy::Checked,
                    &|| {},
                    &environment
                )
                .err(),
                Some(LocalProtectionError::WrongPasswordOrFactor)
            );
        }
    }

    /// A password-only wrap takes no factor: the factor entry points refuse it
    /// without asking the adapter anything.
    #[test]
    fn the_factor_entry_points_refuse_a_password_only_wrap_without_asking_the_adapter() {
        use factor_modes::{
            FactorAccess, change_password_with_factor_ungated, unlock_with_factor_ungated,
        };
        use pigeon_platform::keystore::KeyLocator;

        let _lock = exclusive_memory_lock();
        let (probe, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = environment(PasswordRule::Mandatory, &probe, &clock, &gate);
        let (_, wrapped) = frozen_password_only();
        let (source, locator) = (keychain(0x80), KeyLocator::default());
        let access = FactorAccess::new(&source, &locator);
        let typed = password_for_unlock(FROZEN_PASSWORD);
        assert_eq!(
            unlock_with_factor_ungated(
                &wrapped,
                Some(&typed),
                access,
                RamPolicy::Checked,
                &|| {},
                &environment
            )
            .err(),
            Some(LocalProtectionError::InputsDoNotMatchMode)
        );
        assert_eq!(
            change_password_with_factor_ungated(
                &wrapped,
                &typed,
                &password("next one please"),
                access,
                &environment
            )
            .err(),
            Some(LocalProtectionError::InputsDoNotMatchMode)
        );
        assert_eq!(source.call_order(), "");
    }
}
