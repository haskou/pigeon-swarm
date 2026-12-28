// SPDX-License-Identifier: AGPL-3.0-only
//! Create, unlock, raise and re-wrap, for every mode (crate-private).
//!
//! The public functions of `local_protection` and of its `factor_modes`
//! module are thin entry points over these. A factor reaches the engine only
//! as a [`GatedFactor`], made by `factor_modes` after the adapter's kind and
//! presence report passed the gate.

use std::time::Duration;

use pigeon_platform::capability::{NoPasswordCapability, Presence};
use pigeon_platform::memory::MemInfo;

use super::factor_modes::GatedFactor;
use super::format::{KeySource, Wrap};
use super::mode::{FactorKindId, Mode, NoPasswordConditions, check_mode};
use super::wrap_writer::{Parameters, wrap_key, write};
use super::{RootKey, SeedHedge, UnlockEnvironment, Unlocked, UnlockedKind, WrappedRootKey, seal};
use crate::error::LocalProtectionError;
use crate::kdf::RamPolicy;
use crate::kdf::cost::PasswordHeader;
use crate::kdf::upgrade::FLOOR_KIB;
use crate::password::Password;

/// What the user and the factor port supply, one variant per mode.
pub(crate) enum Secrets<'a> {
    /// `pigeon.unlock.v1`.
    PasswordAndFactor {
        password: &'a Password,
        factor: &'a GatedFactor,
    },
    /// `pigeon.unlock.nopw.v1` (desktop, T0). The factor carries the presence
    /// report its own adapter gave for the key (ADR 0008 section 2.9 rule 1),
    /// asked before the factor call; no caller supplies it.
    NoPassword { factor: &'a GatedFactor },
    /// `pigeon.unlock.pwonly.v1` (T2).
    PasswordOnly { password: &'a Password },
}

impl Secrets<'_> {
    /// Refuses a password that did not come from `Password::for_set`: called by every write of a
    /// new password.
    pub(crate) fn require_new_password(&self) -> Result<(), LocalProtectionError> {
        match self {
            Self::PasswordAndFactor { password, .. } | Self::PasswordOnly { password }
                if !password.is_for_set() =>
            {
                Err(LocalProtectionError::PasswordNotForSet)
            }
            Self::PasswordAndFactor { .. }
            | Self::PasswordOnly { .. }
            | Self::NoPassword { .. } => Ok(()),
        }
    }

    /// The adapter's presence report as the gate sees it: only a no-password
    /// factor carries one, so any other input cannot open a no-password wrap.
    pub(super) const fn presence(&self) -> Presence {
        match self {
            Self::NoPassword { factor } => factor.presence(),
            Self::PasswordAndFactor { .. } | Self::PasswordOnly { .. } => Presence::NotEnforced,
        }
    }

    const fn mode(&self) -> Mode {
        match self {
            Self::PasswordAndFactor { .. } => Mode::PasswordAndFactor,
            Self::NoPassword { .. } => Mode::NoPassword,
            Self::PasswordOnly { .. } => Mode::PasswordOnly,
        }
    }
}

/// The parameters of a password-mode re-wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// Same `m` and `pinned` as the current wrap (password change).
    Current,
    /// The spec floor with `pinned` set ("Reduce memory use").
    FloorPinned,
}

/// The `m` and `pinned` a new wrap of the root key is written with (ADR 0002
/// section 2.5): a new root key starts at the floor, unpinned; a re-wrap onto
/// another kind carries those of the wrap whose tag just verified (section
/// 2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Carried {
    pub(crate) memory_kib: u32,
    pub(crate) pinned: bool,
}

impl Carried {
    /// A new root key: the spec floor, `pinned` clear (the test cost ignores it).
    pub(crate) const NEW: Self = Self {
        memory_kib: FLOOR_KIB,
        pinned: false,
    };
}

/// The `none` kind of tier T2.
pub(super) const fn kind_none() -> FactorKindId {
    FactorKindId::NONE
}

/// The conditions of the no-password mode for this process (ADR 0008
/// section 2.9 rule 1): the caller's rule, this build's own platform
/// capability (the writer and the reader consult it, never the caller's word
/// for it) and the adapter's presence report carried by `secrets`.
pub(super) fn no_password_conditions(
    environment: &UnlockEnvironment<'_>,
    secrets: &Secrets<'_>,
) -> NoPasswordConditions {
    NoPasswordConditions {
        rule: environment.password_rule,
        capability: NoPasswordCapability::CURRENT,
        presence: secrets.presence(),
    }
}

/// A new root key under `secrets` at the floor, `pinned` clear.
#[cfg(test)]
pub(crate) fn create(
    secrets: &Secrets<'_>,
    kind: FactorKindId,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    create_with(secrets, kind, None, environment)
}

/// Creates a new root key and its wrap (what the tests' `create` wrapper
/// calls with no seed), with the root key hedged with the seed and the process
/// context of `hedge` when one is given (ADR 0013 row 3).
pub(crate) fn create_with(
    secrets: &Secrets<'_>,
    kind: FactorKindId,
    hedge: Option<SeedHedge<'_>>,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    check_mode(
        no_password_conditions(environment, secrets),
        secrets.mode(),
        kind,
    )?;
    secrets.require_new_password()?;
    let root_key = RootKey::generate(hedge);
    let wrapped = wrap_root_key(&root_key, secrets, kind, Carried::NEW, environment)?;
    Ok((root_key, wrapped))
}

/// Wraps `root_key` under `secrets` and `kind` with the `m` and `pinned` of
/// `carried`: [`Carried::NEW`] for a root key made just before (the T1 set-up
/// makes the root key, then the T1 value from its `HK`, then the factor; ADR
/// 0013 row 20), or the values of [`open_password_only`] for a
/// re-wrap of an existing one. The pair is checked again here,
/// before any derivation.
pub(crate) fn wrap_root_key(
    root_key: &RootKey,
    secrets: &Secrets<'_>,
    kind: FactorKindId,
    carried: Carried,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    check_mode(
        no_password_conditions(environment, secrets),
        secrets.mode(),
        kind,
    )?;
    secrets.require_new_password()?;
    let parameters = Parameters {
        mode: secrets.mode(),
        kind,
        memory_kib: carried.memory_kib,
        pinned: carried.pinned,
    };
    let (wrapped, _) = write(
        root_key,
        parameters,
        environment.password_rule,
        secrets,
        environment.memory.read(),
        None,
        environment.kdf_cost,
    )?;
    Ok(wrapped)
}

/// [`unlock_noticing`] with nothing told of a raise: the form of the unit
/// tests that do not look at the notice.
#[cfg(test)]
pub(crate) fn unlock(
    wrapped: &WrappedRootKey,
    secrets: &Secrets<'_>,
    ram: RamPolicy,
    environment: &UnlockEnvironment<'_>,
) -> Result<Unlocked, LocalProtectionError> {
    unlock_noticing(wrapped, secrets, ram, &|| {}, environment)
}

/// Opens `wrapped`, then tries one raise (ADR 0002 section 2.5), calling
/// `raise_starts` once right before the derivation of a raise.
pub(crate) fn unlock_noticing(
    wrapped: &WrappedRootKey,
    secrets: &Secrets<'_>,
    ram: RamPolicy,
    raise_starts: &dyn Fn(),
    environment: &UnlockEnvironment<'_>,
) -> Result<Unlocked, LocalProtectionError> {
    let wrap = &wrapped.0;
    check_mode(
        no_password_conditions(environment, secrets),
        wrap.mode,
        wrap.kind,
    )?;
    let first_reading = environment.memory.read();
    let may_raise = wrap.mode.takes_password()
        && first_reading.is_some()
        && !environment.upgrade_gate.is_taken();
    let clock = may_raise.then_some(environment.clock);
    let (wrap_key, elapsed) = wrap_key(
        wrap,
        secrets,
        first_reading,
        ram,
        clock,
        environment.kdf_cost,
    )?;
    let root_key = seal::open_root_key(&wrap_key, wrap)?;
    drop(wrap_key);
    // `wrap.pinned` is read only now, after the tag verified (section 2.5).
    let raised = elapsed.and_then(|elapsed| {
        #[cfg(feature = "test-support")]
        crate::kdf_timing::record_unlock_elapsed(elapsed);
        raise(
            &root_key,
            wrap,
            secrets,
            elapsed,
            first_reading,
            raise_starts,
            environment,
        )
    });
    // The kind is the header's, which the AAD just authenticated; the token names this wrap and
    // the raised one, nothing else.
    let kind = UnlockedKind {
        opened: *wrap,
        raised: raised.as_ref().map(|raised| raised.0),
    };
    Ok(Unlocked {
        root_key,
        raised,
        kind,
    })
}

/// A password-mode re-wrap: opens `current` with `proving` first (so the
/// root key, `m` and `pinned` come from a wrap whose tag has just verified,
/// ADR 0002 section 2.5), then writes it under `new_secrets` with fresh salt
/// and nonce.
pub(crate) fn rewrap_password(
    current: &WrappedRootKey,
    proving: &Secrets<'_>,
    new_secrets: &Secrets<'_>,
    target: Target,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let (wrap, header, root_key) = open_password_wrap(current, proving, new_secrets, environment)?;
    let (memory_kib, pinned) = match target {
        Target::Current => (header.memory_kib(), wrap.pinned),
        Target::FloorPinned => (FLOOR_KIB, true),
    };
    let parameters = Parameters {
        mode: wrap.mode,
        kind: wrap.kind,
        memory_kib,
        pinned,
    };
    write(
        &root_key,
        parameters,
        environment.password_rule,
        new_secrets,
        environment.memory.read(),
        None,
        environment.kdf_cost,
    )
    .map(|(wrapped, _)| wrapped)
}

/// "Strengthen now": open `current`, clear `pinned` at the current `m` (timed),
/// then raise once if the machine allows it.
pub(crate) fn strengthen(
    current: &WrappedRootKey,
    secrets: &Secrets<'_>,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let (wrap, header, root_key) = open_password_wrap(current, secrets, secrets, environment)?;
    let parameters = Parameters {
        mode: wrap.mode,
        kind: wrap.kind,
        memory_kib: header.memory_kib(),
        pinned: false,
    };
    let reading = environment.memory.read();
    let (unpinned, elapsed) = write(
        &root_key,
        parameters,
        environment.password_rule,
        secrets,
        reading,
        Some(environment.clock),
        environment.kdf_cost,
    )?;
    let raised = elapsed.and_then(|elapsed| {
        let target = environment.kdf_cost.plan_raise(
            header.memory_kib(),
            elapsed,
            environment.memory.read(),
            false,
            environment.budget,
        )?;
        let raised = Parameters {
            memory_kib: target,
            ..parameters
        };
        write(
            &root_key,
            raised,
            environment.password_rule,
            secrets,
            environment.memory.read(),
            None,
            environment.kdf_cost,
        )
        .ok()
    });
    Ok(raised.map_or(unpinned, |(wrapped, _)| wrapped))
}

/// The proving open of a re-wrap onto another kind (step s2 of
/// `factor_modes::os_keychain::rewrap`): opens the password-only `current` with `password`,
/// never through the raise path of [`unlock`] and never taking the upgrade
/// gate, and returns its root key with the `m` and the authenticated `pinned`
/// the new wrap carries (ADR 0002 sections 2.5 and 2.7).
pub(crate) fn open_password_only(
    current: &WrappedRootKey,
    password: &Password,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, Carried), LocalProtectionError> {
    let proving = Secrets::PasswordOnly { password };
    let (wrap, header, root_key) = open_password_wrap(current, &proving, &proving, environment)?;
    let carried = Carried {
        memory_kib: header.memory_kib(),
        pinned: wrap.pinned,
    };
    Ok((root_key, carried))
}

/// Opens a password-mode wrap for a re-wrap: allowed pair, a password mode,
/// `proving` and `new_secrets` of that same mode, then the real unlock
/// (always [`RamPolicy::Checked`]: a re-wrap is never the "Try anyway" call).
fn open_password_wrap<'w>(
    current: &'w WrappedRootKey,
    proving: &Secrets<'_>,
    new_secrets: &Secrets<'_>,
    environment: &UnlockEnvironment<'_>,
) -> Result<(&'w Wrap, PasswordHeader, RootKey), LocalProtectionError> {
    let wrap = &current.0;
    check_mode(
        no_password_conditions(environment, proving),
        wrap.mode,
        wrap.kind,
    )?;
    let KeySource::Password(header) = wrap.key_source else {
        return Err(LocalProtectionError::InputsDoNotMatchMode);
    };
    if proving.mode() != wrap.mode || new_secrets.mode() != wrap.mode {
        return Err(LocalProtectionError::InputsDoNotMatchMode);
    }
    let (wrap_key, _) = wrap_key(
        wrap,
        proving,
        environment.memory.read(),
        RamPolicy::Checked,
        None,
        environment.kdf_cost,
    )?;
    let root_key = seal::open_root_key(&wrap_key, wrap)?;
    Ok((wrap, header, root_key))
}

/// One raise attempt after a successful unlock: plan on the first reading,
/// take the process's gate, read again (section 2.5 step 4) and plan on that.
/// When that plan gives a raise, `raise_starts` is called once, right before
/// its derivation; it gets nothing and returns nothing, so it can tell a
/// caller that a raise runs and nothing else. A panic of `raise_starts` is
/// caught and ignored, and the raise goes on: the notice is not part of the
/// unlock. Any failure is "no raise", never an unlock failure.
fn raise(
    root_key: &RootKey,
    wrap: &Wrap,
    secrets: &Secrets<'_>,
    elapsed: Duration,
    first_reading: Option<MemInfo>,
    raise_starts: &dyn Fn(),
    environment: &UnlockEnvironment<'_>,
) -> Option<WrappedRootKey> {
    let KeySource::Password(header) = wrap.key_source else {
        return None;
    };
    let current = header.memory_kib();
    environment.kdf_cost.plan_raise(
        current,
        elapsed,
        first_reading,
        wrap.pinned,
        environment.budget,
    )?;
    if !environment.upgrade_gate.take() {
        return None;
    }
    let fresh_reading = environment.memory.read();
    let target = environment.kdf_cost.plan_raise(
        current,
        elapsed,
        fresh_reading,
        wrap.pinned,
        environment.budget,
    )?;
    let parameters = Parameters {
        mode: wrap.mode,
        kind: wrap.kind,
        memory_kib: target,
        pinned: wrap.pinned,
    };
    // The panic of a caller's notice must not end the unlock (ADR 0002
    // section 2.5.1): the notice holds no state of this function, so nothing
    // is left half-done when it unwinds.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(raise_starts));
    write(
        root_key,
        parameters,
        environment.password_rule,
        secrets,
        fresh_reading,
        None,
        environment.kdf_cost,
    )
    .ok()
    .map(|(wrapped, _)| wrapped)
}

#[cfg(test)]
mod test_cost_tests {
    //! The engine under the test-cost policy of ADR 0002 section 2.3
    //! (amendment 2026-11-10).
    //!
    //! These tests drive the engine directly and stay outside every nextest
    //! group override: a test-cost derivation runs anywhere, and the one
    //! production derivation here is the planted case the runtime group check
    //! must refuse. Real Argon2id, HKDF and AES-256-GCM throughout.

    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::Duration;

    use pigeon_platform::monotonic::ManualMonotonicClock;

    use super::*;
    use crate::kdf::cost::KdfCost;
    use crate::kdf::cost::test_cost;
    use crate::kdf::{HeaderError, KdfError, UnlockBudget};
    use crate::local_protection::{PasswordRule, UpgradeGate};
    use crate::mothers::doubles::FixedMemory;

    /// Bytes 4 to 17 of a test-cost wrap: `alg` 1, `version` 0x13, `m` 16384,
    /// `t` 1, `p` 4 (little-endian `u32`); the salt follows.
    const TEST_TUPLE: [u8; 14] = [1, 0x13, 0, 0x40, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0];

    /// A machine with 64 GiB free and 64 GiB total: every raise the product
    /// policy plans fits.
    const PLENTY: FixedMemory = FixedMemory(MemInfo {
        available: 64 << 30,
        total: 64 << 30,
    });

    fn with_environment<T>(cost: KdfCost, run: impl FnOnce(&UnlockEnvironment<'_>) -> T) -> T {
        let clock = ManualMonotonicClock::stepping(Duration::from_millis(1));
        let gate = UpgradeGate::new();
        let environment = UnlockEnvironment {
            password_rule: PasswordRule::Mandatory,
            memory: &PLENTY,
            clock: &clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &gate,
            kdf_cost: cost,
        };
        run(&environment)
    }

    fn for_set(typed: &str) -> Password {
        Password::for_set(typed).expect("valid")
    }

    fn for_unlock(typed: &str) -> Password {
        Password::for_unlock(typed).expect("valid")
    }

    fn create_at(
        password: &Password,
        environment: &UnlockEnvironment<'_>,
    ) -> (RootKey, WrappedRootKey) {
        create(
            &Secrets::PasswordOnly { password },
            kind_none(),
            environment,
        )
        .expect("create")
    }

    fn carries_the_test_tuple(wrapped: &WrappedRootKey) -> bool {
        wrapped.to_bytes()[4..18] == TEST_TUPLE
    }

    fn is_pinned(wrapped: &WrappedRootKey) -> bool {
        wrapped.to_bytes()[3] & 1 == 1
    }

    /// A new wrap, a password change, "Reduce memory use" and "Strengthen
    /// now" all write the test tuple, and each keeps or sets `pinned` as the
    /// product does.
    #[test]
    fn every_test_cost_write_carries_the_test_tuple() {
        with_environment(test_cost::policy(), |environment| {
            let (old, new) = (
                for_set("the old words of a test"),
                for_set("the new words of a test"),
            );
            let (_root_key, created) = create_at(&old, environment);
            assert!(carries_the_test_tuple(&created) && !is_pinned(&created));

            let (old_secrets, new_secrets) = (
                Secrets::PasswordOnly { password: &old },
                Secrets::PasswordOnly { password: &new },
            );
            let floor = rewrap_password(
                &created,
                &old_secrets,
                &old_secrets,
                Target::FloorPinned,
                environment,
            )
            .expect("reduce memory use");
            assert!(carries_the_test_tuple(&floor) && is_pinned(&floor));

            let changed = rewrap_password(
                &floor,
                &old_secrets,
                &new_secrets,
                Target::Current,
                environment,
            )
            .expect("change the password");
            assert!(carries_the_test_tuple(&changed) && is_pinned(&changed));

            let strengthened = strengthen(&changed, &new_secrets, environment).expect("strengthen");
            assert!(carries_the_test_tuple(&strengthened) && !is_pinned(&strengthened));
        });
    }

    /// With 64 GiB free and total and a derivation measured at 1 ms, the
    /// test cost raises neither on unlock nor on "Strengthen now".
    #[test]
    fn the_test_cost_never_raises() {
        with_environment(test_cost::policy(), |environment| {
            let password = for_set("a password never raised");
            let (_root_key, wrapped) = create_at(&password, environment);
            let secrets = Secrets::PasswordOnly {
                password: &password,
            };
            let unlocked =
                unlock(&wrapped, &secrets, RamPolicy::Checked, environment).expect("unlock");
            assert!(unlocked.into_parts_ungated().1.is_none(), "no raised wrap");
            assert!(
                !environment.upgrade_gate.is_taken(),
                "no raise was even planned"
            );
            let strengthened = strengthen(&wrapped, &secrets, environment).expect("strengthen");
            assert!(carries_the_test_tuple(&strengthened));
        });
    }

    /// A test-cost wrap opens with its password and with nothing else.
    #[test]
    fn a_test_cost_wrap_opens_only_with_its_password() {
        with_environment(test_cost::policy(), |environment| {
            let (root_key, wrapped) = create_at(&for_set("the right words of a test"), environment);
            let right = for_unlock("the right words of a test");
            let unlocked = unlock(
                &wrapped,
                &Secrets::PasswordOnly { password: &right },
                RamPolicy::Checked,
                environment,
            )
            .expect("the right password opens");
            assert!(unlocked.into_parts_ungated().0.same_as(&root_key));
            let wrong = for_unlock("the right words of a tesz");
            assert_eq!(
                unlock(
                    &wrapped,
                    &Secrets::PasswordOnly { password: &wrong },
                    RamPolicy::Checked,
                    environment,
                )
                .err(),
                Some(LocalProtectionError::WrongPasswordOrFactor)
            );
        });
    }

    /// The product reader, with or without the explicit production cost,
    /// refuses a wrap the test-cost writer made, on its header, before any
    /// derivation; the test reader takes the same bytes back. A test-cost
    /// header read by the test reader and unlocked in a production
    /// environment fails closed at the same check.
    #[test]
    fn the_production_cost_refuses_a_test_cost_wrap() {
        let password = for_set("test cost words");
        let (_root_key, wrapped) = with_environment(test_cost::policy(), |environment| {
            create_at(&password, environment)
        });
        let bytes = wrapped.to_bytes();
        let refused = Some(LocalProtectionError::Kdf(KdfError::Header(
            HeaderError::MemoryBelowFloor,
        )));
        assert_eq!(WrappedRootKey::from_bytes(&bytes).err(), refused);
        assert_eq!(
            WrappedRootKey::from_bytes_with_cost(&bytes, KdfCost::PRODUCTION).err(),
            refused
        );
        let reread = WrappedRootKey::from_bytes_with_cost(&bytes, test_cost::policy());
        assert!(
            reread == Ok(wrapped.clone()),
            "the test reader takes it back"
        );
        with_environment(KdfCost::PRODUCTION, |environment| {
            let secrets = Secrets::PasswordOnly {
                password: &for_unlock("test cost words"),
            };
            assert_eq!(
                unlock(&wrapped, &secrets, RamPolicy::Checked, environment).err(),
                refused
            );
        });
    }

    /// The nextest group of this test, `None` outside nextest. The tests of
    /// this module stay outside every group override, so under nextest it is
    /// `@global` (the precondition of the two group tests below).
    fn nextest_group() -> Option<String> {
        std::env::var_os("NEXTEST")?;
        let group = std::env::var("NEXTEST_TEST_GROUP").ok();
        assert_eq!(
            group.as_deref(),
            Some("@global"),
            "precondition: this test stays outside every nextest group"
        );
        group
    }

    /// A test-cost create and unlock derive under nextest outside the
    /// `argon2-heavy` group: the test derivation does not pass the group check.
    #[test]
    fn a_test_cost_unlock_runs_outside_the_argon2_group() {
        let _group = nextest_group();
        with_environment(test_cost::policy(), |environment| {
            let password = for_set("outside the group");
            let (root_key, wrapped) = create_at(&password, environment);
            let unlocked = unlock(
                &wrapped,
                &Secrets::PasswordOnly {
                    password: &password,
                },
                RamPolicy::Checked,
                environment,
            )
            .expect("the test cost derives outside the group");
            assert!(unlocked.into_parts_ungated().0.same_as(&root_key));
        });
    }

    /// A production create through the same engine entry is refused by
    /// the group check under nextest outside the group, before the matrix is
    /// allocated; under plain `cargo test` (no `NEXTEST`) it derives.
    #[test]
    fn a_production_derivation_outside_the_argon2_group_is_refused() {
        let group = nextest_group();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            with_environment(KdfCost::PRODUCTION, |environment| {
                create(
                    &Secrets::PasswordOnly {
                        password: &for_set("production words"),
                    },
                    kind_none(),
                    environment,
                )
                .map(|_| ())
            })
        }));
        if group.is_none() {
            assert_eq!(outcome.ok(), Some(Ok(())), "plain cargo test derives");
            return;
        }
        let payload = outcome.expect_err("the group holder refuses the production derivation");
        let message = payload
            .downcast_ref::<String>()
            .expect("the refusal is a formatted message");
        assert!(message.contains("`argon2-heavy`"), "{message}");
        assert!(message.contains("`@global`"), "{message}");
    }
}
