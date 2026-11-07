// SPDX-License-Identifier: AGPL-3.0-only
//! The two factor modes of the root-key wrap (ADR 0002 section 2.6, ADR 0008
//! section 2.9): `pigeon.unlock.v1` (password and factor, tiers T0 and T1) and
//! `pigeon.unlock.nopw.v1` (factor only, desktop T0 with user presence).
//!
//! The caller passes the keystore adapter and the locator of its key
//! ([`FactorAccess`]), never a factor or a presence claim: the kind, the
//! presence report and the factor all come from that one object (card
//! PS-210, security-lead PS-307). Order of every operation:
//!
//! 1. the adapter's kind must be the wrap's kind (ADR 0008 section 2.7 rule
//!    4), else a temporary failure, and no other kind is tried;
//! 2. the adapter reports presence for the key ([`FactorSource::presence`]);
//! 3. `check_mode` decides the (mode, kind) pair with that report, this
//!    build's platform capability and the caller's rule (section 2.9 rule 1);
//! 4. the inputs must fit the mode (a password exactly when the mode takes
//!    one);
//! 5. only then is the adapter asked for its raw output and the factor made
//!    (twice at creation, section 2.8 rule 2), before any Argon2, HKDF or
//!    AEAD of the wrap.
//!
//! The engine checks the pair again before it derives, and `write` checks it
//! once more before it seals (defence in depth).
//!
//! Tier T1 (`os-keychain`), whose factor input `crypto` draws itself, is set
//! up through [`os_keychain`] (card PS-211), over the same gate: for a new
//! root key, or as the re-wrap of the existing root key of a password-only
//! profile, whose token `pigeon-store` writes onto T1 (card PS-973).

pub mod os_keychain;
#[cfg(test)]
mod tests;

use pigeon_platform::capability::{NoPasswordCapability, Presence};
use pigeon_platform::keystore::{FactorKind, FactorSource, KeyLocator};

use super::engine::{self, Secrets, Target};
use super::mode::{FactorKindId, Mode, NoPasswordConditions, check_mode};
use super::{PasswordRule, RootKey, SeedHedge, UnlockEnvironment, Unlocked, WrappedRootKey};
use crate::clock::Clock;
use crate::error::LocalProtectionError;
use crate::factor::{self, Factor};
use crate::kdf::RamPolicy;
use crate::password::Password;
use crate::random;
use crate::random::process_context::PROCESS;
use crate::seed::Seed;

/// The keystore factor of a wrap: the adapter of one kind and the locator of
/// its key (ADR 0008 sections 2.7 and 2.10). The presence report and the
/// factor are both asked from this one adapter.
#[derive(Clone, Copy)]
pub struct FactorAccess<'a> {
    source: &'a dyn FactorSource,
    locator: &'a KeyLocator,
}

impl<'a> FactorAccess<'a> {
    /// The adapter `source` and the locator of its key, as read from the
    /// locator file of the wrap's kind.
    #[must_use]
    pub const fn new(source: &'a dyn FactorSource, locator: &'a KeyLocator) -> Self {
        Self { source, locator }
    }
}

/// A factor made through the gate, with the presence report its adapter gave
/// for the same key (crate-private; built only by [`gated_factor`] and the
/// tests).
pub(crate) struct GatedFactor {
    factor: Factor,
    presence: Presence,
}

impl GatedFactor {
    pub(super) const fn factor(&self) -> &Factor {
        &self.factor
    }

    pub(super) const fn presence(&self) -> Presence {
        self.presence
    }

    /// A factor of the given bytes and presence report, for the engine tests.
    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: [u8; 32], presence: Presence) -> Self {
        Self {
            factor: Factor::from_test_bytes(bytes),
            presence,
        }
    }
}

/// Whether the factor is for a new wrap (asked twice) or for an existing one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Creation,
    Existing,
}

/// The mode the inputs ask for: password and factor, or factor only.
const fn mode_of_inputs(password: Option<&Password>) -> Mode {
    if password.is_some() {
        Mode::PasswordAndFactor
    } else {
        Mode::NoPassword
    }
}

/// Steps 1 to 5 of the module documentation.
fn gated_factor(
    access: FactorAccess<'_>,
    rule: PasswordRule,
    wrap_mode: Mode,
    input_mode: Mode,
    kind: FactorKindId,
    purpose: Purpose,
) -> Result<GatedFactor, LocalProtectionError> {
    if wrap_mode == Mode::PasswordOnly {
        // A password-only wrap takes no factor: nothing is asked of the adapter.
        return Err(LocalProtectionError::InputsDoNotMatchMode);
    }
    let expected = FactorKind::from_id(kind.byte()).ok_or(LocalProtectionError::ModeNotAllowed)?;
    factor::require_kind(access.source, expected)?;
    let presence = access.source.presence(access.locator);
    let conditions = NoPasswordConditions {
        rule,
        capability: NoPasswordCapability::CURRENT,
        presence,
    };
    check_mode(conditions, wrap_mode, kind)?;
    if wrap_mode != input_mode {
        return Err(LocalProtectionError::InputsDoNotMatchMode);
    }
    let factor = match purpose {
        Purpose::Creation => {
            factor::derive_factor_for_creation(access.source, access.locator, expected)
        }
        Purpose::Existing => factor::derive_factor_of_kind(access.source, access.locator, expected),
    }?;
    Ok(GatedFactor { factor, presence })
}

/// The secrets of a factor mode.
fn secrets<'a>(password: Option<&'a Password>, factor: &'a GatedFactor) -> Secrets<'a> {
    match password {
        Some(password) => Secrets::PasswordAndFactor { password, factor },
        None => Secrets::NoPassword { factor },
    }
}

/// Creates a new root key protected by the keystore factor of `access`, with
/// `password` (`pigeon.unlock.v1`, tiers T0 and T1) or without one
/// (`pigeon.unlock.nopw.v1`, desktop T0 whose key enforces user presence
/// only), at the spec floor. The wrap's kind is the adapter's kind.
///
/// The root key is hedged with `seed` and the process context read from
/// `clock` (ADR 0013 section 3.2 row 3), as in
/// [`super::create_password_only_with_seed`]: a factor tier is set up when the
/// account's seed is in memory (creation, restore, linking).
///
/// # Errors
///
/// [`LocalProtectionError::PasswordNotForSet`] for a password not built by
/// [`Password::for_set`]; [`LocalProtectionError::ModeNotAllowed`] for a
/// refused (mode, kind) pair, for example no password on the web or mobile,
/// with T1 or `linux-tpm`, or with a key whose adapter does not report
/// "presence enforced", and for an adapter of kind `os-keychain`, whose value
/// only [`os_keychain::create_with_os_keychain`] draws and stores (asked
/// nothing); [`LocalProtectionError::Factor`] for key loss, a
/// temporary failure of the adapter, an adapter of kind `none`, or an adapter
/// fault (wrong length, all zero bytes, two different factors); and as
/// [`super::create_password_only`]. Nothing is returned to store on any error.
pub fn create_with_factor(
    password: Option<&Password>,
    access: FactorAccess<'_>,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    if password.is_some_and(|password| !password.is_for_set()) {
        return Err(LocalProtectionError::PasswordNotForSet);
    }
    let source_kind = access.source.kind();
    if source_kind == FactorKind::OsKeychain {
        // T1 values are made by `crypto` (ADR 0008 section 2.7 rule 3): only
        // `os_keychain::create_with_os_keychain` draws one and stores it.
        return Err(LocalProtectionError::ModeNotAllowed);
    }
    let kind =
        FactorKindId::from_byte(source_kind.id()).ok_or(LocalProtectionError::ModeNotAllowed)?;
    let mode = mode_of_inputs(password);
    let factor = gated_factor(
        access,
        environment.password_rule,
        mode,
        mode,
        kind,
        Purpose::Creation,
    )?;
    let context = PROCESS
        .next_context(random::ROOT_KEY_DOMAIN, clock)
        .map_err(|_| LocalProtectionError::Internal)?;
    engine::create_with(
        &secrets(password, &factor),
        kind,
        Some(SeedHedge { seed, context }),
        environment,
    )
}

/// Unlocks a factor-mode wrap with the factor of `access`, and `password` when
/// the wrap has one, then raises its parameters when the machine allows it
/// (password mode only, ADR 0002 section 2.5).
///
/// # Errors
///
/// [`LocalProtectionError::Factor`] with
/// [`crate::factor::FactorError::Temporary`] when the adapter is not of the
/// wrap's kind; [`LocalProtectionError::ModeNotAllowed`] for a refused pair
/// (checked before the adapter is asked for a factor);
/// [`LocalProtectionError::InputsDoNotMatchMode`] when `password` is given
/// for a no-password wrap or missing for a password wrap, or for a
/// password-only wrap; [`LocalProtectionError::Factor`] for key loss or a
/// temporary failure; [`LocalProtectionError::WrongPasswordOrFactor`];
/// [`LocalProtectionError::Kdf`].
pub fn unlock_with_factor(
    wrapped: &WrappedRootKey,
    password: Option<&Password>,
    access: FactorAccess<'_>,
    ram: RamPolicy,
    environment: &UnlockEnvironment<'_>,
) -> Result<Unlocked, LocalProtectionError> {
    let wrap = &wrapped.0;
    let factor = gated_factor(
        access,
        environment.password_rule,
        wrap.mode,
        mode_of_inputs(password),
        wrap.kind,
        Purpose::Existing,
    )?;
    engine::unlock(wrapped, &secrets(password, &factor), ram, environment)
}

/// Changes the password of a password-and-factor wrap: opens `current` with
/// `old_password` and the factor of `access`, then re-wraps the same root key
/// under `new_password` and the same factor, with a fresh salt and nonce, the
/// current `m` and the authenticated `pinned` flag (ADR 0002 section 2.7).
/// Nothing is written by this function.
///
/// # Errors
///
/// [`LocalProtectionError::PasswordNotForSet`] when `new_password` was not
/// built by [`Password::for_set`] (checked before the adapter is asked for
/// anything); [`LocalProtectionError::InputsDoNotMatchMode`] when `current`
/// is not a password-and-factor wrap; and as [`unlock_with_factor`].
pub fn change_password_with_factor(
    current: &WrappedRootKey,
    old_password: &Password,
    new_password: &Password,
    access: FactorAccess<'_>,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    if !new_password.is_for_set() {
        return Err(LocalProtectionError::PasswordNotForSet);
    }
    let wrap = &current.0;
    let factor = gated_factor(
        access,
        environment.password_rule,
        wrap.mode,
        Mode::PasswordAndFactor,
        wrap.kind,
        Purpose::Existing,
    )?;
    engine::rewrap_password(
        current,
        &secrets(Some(old_password), &factor),
        &secrets(Some(new_password), &factor),
        Target::Current,
        environment,
    )
}
