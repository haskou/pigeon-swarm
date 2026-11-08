// SPDX-License-Identifier: AGPL-3.0-only
//! Create, unlock, raise and re-wrap, for every mode (crate-private).
//!
//! The public functions of `local_protection` and of its `factor_modes`
//! module are thin entry points over these. A factor reaches the engine only
//! as a [`GatedFactor`], made by `factor_modes` after the adapter's kind and
//! presence report passed the gate (card PS-210).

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
use crate::kdf::header::KdfHeader;
use crate::kdf::upgrade::{FLOOR_KIB, plan_upgrade};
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
    /// Refuses a password that did not come from `Password::for_set` (review
    /// SL-R-PS021 finding 3): called by every write of a new password.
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
/// 2.7, holder SL-HOLD-PS973 F2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Carried {
    pub(crate) memory_kib: u32,
    pub(crate) pinned: bool,
}

impl Carried {
    /// A new root key: the spec floor, `pinned` clear.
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
/// 0013 row 20, card PS-211), or the values of [`open_password_only`] for a
/// re-wrap of an existing one (card PS-973). The pair is checked again here,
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
    )?;
    Ok(wrapped)
}

/// Opens `wrapped`, then tries one raise (ADR 0002 section 2.5).
pub(crate) fn unlock(
    wrapped: &WrappedRootKey,
    secrets: &Secrets<'_>,
    ram: RamPolicy,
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
    let (wrap_key, elapsed) = wrap_key(wrap, secrets, first_reading, ram, clock)?;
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
            environment,
        )
    });
    // The kind is the header's, which the AAD just authenticated (PS-247);
    // the token names this wrap and the raised one, nothing else (PS-841).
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
    )?;
    let raised = elapsed.and_then(|elapsed| {
        let target = plan_upgrade(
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
        )
        .ok()
    });
    Ok(raised.map_or(unpinned, |(wrapped, _)| wrapped))
}

/// The proving open of a re-wrap onto another kind (card PS-973, holder
/// SL-HOLD-PS973 H2 s2): opens the password-only `current` with `password`,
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
) -> Result<(&'w Wrap, KdfHeader, RootKey), LocalProtectionError> {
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
    )?;
    let root_key = seal::open_root_key(&wrap_key, wrap)?;
    Ok((wrap, header, root_key))
}

/// One raise attempt after a successful unlock: plan on the first reading,
/// take the process's gate, read again (section 2.5 step 4) and plan on that.
/// Any failure is "no raise", never an unlock failure.
fn raise(
    root_key: &RootKey,
    wrap: &Wrap,
    secrets: &Secrets<'_>,
    elapsed: Duration,
    first_reading: Option<MemInfo>,
    environment: &UnlockEnvironment<'_>,
) -> Option<WrappedRootKey> {
    let KeySource::Password(header) = wrap.key_source else {
        return None;
    };
    let current = header.memory_kib();
    plan_upgrade(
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
    let target = plan_upgrade(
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
    write(
        root_key,
        parameters,
        environment.password_rule,
        secrets,
        fresh_reading,
        None,
    )
    .ok()
    .map(|(wrapped, _)| wrapped)
}
