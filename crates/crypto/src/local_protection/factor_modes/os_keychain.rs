// SPDX-License-Identifier: AGPL-3.0-only
//! The set-up of tier T1, kind `os-keychain` (ADR 0008 section 2.3 rules 3
//! and 7, section 2.8 row `0x10`; ADR 0013 row 20; card PS-211).
//!
//! T1 is the one kind whose factor input is made by `crypto`: a 32-byte value
//! that the platform store adapter only stores and loads (ADR 0008 section
//! 2.7 rule 3). The order of [`create_with_os_keychain`] is fixed:
//!
//! 1. the checks that need nothing made: a password built for a new wrap and
//!    an adapter of kind `os-keychain` (section 2.7 rule 4). T1 always has a
//!    password (section 2.3 rule 2), so the password is not optional here;
//! 2. the root key, hedged with the seed (ADR 0013 row 3);
//! 3. the T1 value, hedged with the `HK` of that root key (ADR 0013 row 20:
//!    the set-up makes the root key **before** the T1 value, so `HK` always
//!    exists), in the sealed [`T1Value`];
//! 4. an all-zero value is refused (ADR 0008 section 2.8 rule 2) before the
//!    adapter is called;
//! 5. [`FactorSource::create`] stores the value and names the item in the
//!    locator; the value is dropped (and zeroized) right after; a locator
//!    left empty is an adapter fault (no item can be named, so none is read
//!    back or removed);
//! 6. the factor is read back twice through the gate of `factor_modes`
//!    (kind, presence report from the adapter, mode, then the factor; the two
//!    must be equal, section 2.8 rule 2) and must equal the factor of the
//!    value drawn in step 3 (a store that loses or replaces the value is an
//!    adapter fault, not a wrap that never opens again);
//! 7. the root key is wrapped under the password and that factor;
//! 8. on any failure of steps 6 or 7, the item stored in step 5 is removed
//!    again ([`FactorSource::remove`]), so a failed set-up leaves no T1 item
//!    (section 2.8 rule 2).
//!
//! Nothing is returned to store (no wrap, no locator) on any error. Steps 1 to
//! 4 fail before the adapter is asked to store anything; a failure of step 5
//! stores nothing by the adapter's contract.

#[cfg(test)]
mod tests;

use pigeon_platform::keystore::{
    FactorKind, FactorSource, FactorSourceError, KeyLocator, T1Value, TemporaryReason,
};

use super::{FactorAccess, GatedFactor, Purpose, gated_factor};
use crate::clock::Clock;
use crate::error::LocalProtectionError;
use crate::factor::{self, Factor, FactorError};
use crate::local_protection::engine::{self, Secrets};
use crate::local_protection::hedge_key::HedgeKey;
use crate::local_protection::mode::{FactorKindId, Mode};
use crate::local_protection::{RootKey, SeedHedge, UnlockEnvironment, WrappedRootKey};
use crate::password::Password;
use crate::random;
use crate::random::process_context::PROCESS;
use crate::seed::Seed;

/// Sets up tier T1 (kind `os-keychain`) for a new root key protected by
/// `password` and the value that `source` stores, in the order of the module
/// documentation. Returns the root key, its wrap (kind `os-keychain`, mode
/// password and factor) and the locator that names the credential-store item,
/// for the caller to store (ADR 0008 section 2.10); the T1 value itself is
/// only in the OS credential store. The root key is hedged with `seed` and
/// the process context read from `clock` (ADR 0013 row 3), as in
/// [`super::create_with_factor`].
///
/// # Errors
///
/// [`LocalProtectionError::PasswordNotForSet`] for a password not built by
/// [`Password::for_set`]; [`LocalProtectionError::Factor`] with
/// [`FactorError::Temporary`] and `WrongAdapter` for an adapter of another
/// kind; both before the root key is made. [`LocalProtectionError::Factor`]
/// with `AdapterFault` for an all-zero T1 value (before the adapter stores
/// it), a store that reports success but leaves the locator empty (no
/// removal: it named no item), a store that returns another value, or two
/// different read-backs; the adapter's own [`FactorError`] when it cannot
/// store or load; and as [`super::create_with_factor`] for the wrap. Every
/// later error removes the stored item first (step 8); the error is the
/// set-up's, also when the removal fails.
pub fn create_with_os_keychain(
    password: &Password,
    source: &dyn FactorSource,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey, KeyLocator), LocalProtectionError> {
    let kind = check_before_anything_is_made(password, source)?;
    let context = PROCESS
        .next_context(random::ROOT_KEY_DOMAIN, clock)
        .map_err(|_| LocalProtectionError::Internal)?;
    let root_key = RootKey::generate(Some(SeedHedge { seed, context }));
    let (value, expected) = draw_value(&root_key)?;
    let mut locator = KeyLocator::default();
    source
        .create(&mut locator, Some(&value))
        .map_err(FactorError::from)?;
    drop(value);
    if locator.bytes().is_empty() {
        // The adapter broke its contract: it reported success but named no
        // item, so the item cannot be read back or removed (residual of a
        // faulty adapter; nothing names it, no unlock ever reads it).
        return Err(ADAPTER_FAULT);
    }
    match finish(
        &root_key,
        password,
        source,
        &locator,
        &expected,
        environment,
        kind,
    ) {
        Ok(wrapped) => Ok((root_key, wrapped, locator)),
        Err(error) => {
            undo_create(source, &locator);
            Err(error)
        }
    }
}

/// Steps 6 and 7, after the item exists: the read-back through the gate,
/// the comparison with the drawn value's factor, then the wrap.
fn finish(
    root_key: &RootKey,
    password: &Password,
    source: &dyn FactorSource,
    locator: &KeyLocator,
    expected: &Factor,
    environment: &UnlockEnvironment<'_>,
    kind: FactorKindId,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let gated = read_back(FactorAccess::new(source, locator), environment, kind)?;
    if !gated.factor().same_as(expected) {
        return Err(ADAPTER_FAULT);
    }
    engine::wrap_new(
        root_key,
        &Secrets::PasswordAndFactor {
            password,
            factor: &gated,
        },
        kind,
        environment,
    )
}

/// Step 8, on any failure after [`FactorSource::create`] succeeded: the item
/// the set-up just stored is removed, so a failed set-up leaves no T1 item
/// (ADR 0008 section 2.8 rule 2: "nothing is written (no wrap, no locator, no
/// T1 item)"). No wrap or locator names the item yet, so this is not the
/// deletion that section 2.3 rule 1 forbids. If the store cannot remove it,
/// the set-up's own error is still the one returned: it says why the set-up
/// failed, and the item, which no wrap or locator references and which no
/// unlock ever reads, stays orphaned in the store (the stated residual of the
/// producer decision of 2026-11-01 on card PS-211).
fn undo_create(source: &dyn FactorSource, locator: &KeyLocator) {
    // Removed, or not removed in either error class: each outcome is final
    // here (an error leaves the orphan item of the residual above and never
    // replaces the set-up's error). The match names every outcome, so a new
    // error class has to be decided here instead of being dropped.
    match source.remove(locator) {
        Ok(()) | Err(FactorSourceError::KeyLost(_) | FactorSourceError::Temporary(_)) => {}
    }
}

/// Step 1: the checks that need no root key, no value and no adapter call
/// but [`FactorSource::kind`]. The (mode, kind) pair is checked by the gate of
/// step 6 before any factor call, and by the engine before it derives.
fn check_before_anything_is_made(
    password: &Password,
    source: &dyn FactorSource,
) -> Result<FactorKindId, LocalProtectionError> {
    if !password.is_for_set() {
        return Err(LocalProtectionError::PasswordNotForSet);
    }
    factor::require_kind(source, FactorKind::OsKeychain)?;
    FactorKindId::from_byte(FactorKind::OsKeychain.id()).ok_or(LocalProtectionError::Internal)
}

/// Steps 3 and 4: the T1 value of ADR 0013 row 20,
/// `hedged(S = HK, X = empty, domain "pigeon.random.os-keychain-value.v1",
/// context = empty, L = 32)`, and the factor it must read back as. An
/// all-zero value is refused by [`factor::t1_factor`], before the caller hands
/// the value to the adapter.
fn draw_value(root_key: &RootKey) -> Result<(T1Value, Factor), LocalProtectionError> {
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut value = T1Value::zeroed();
    random::hedged(
        random::OS_KEYCHAIN_VALUE_DOMAIN,
        hedge_key.expose(),
        &[],
        &[],
        value.bytes_mut(),
    );
    drop(hedge_key);
    // The tests plant a value (all zero) that a real HKDF output never is
    // (the pattern of `random::planted_or_fresh`).
    #[cfg(test)]
    if let Some(planted) = tests::planted_value() {
        *value.bytes_mut() = planted;
    }
    let expected = factor::t1_factor(&value)?;
    Ok((value, expected))
}

/// Step 6: the factor of the stored value, read back twice through the gate.
fn read_back(
    access: FactorAccess<'_>,
    environment: &UnlockEnvironment<'_>,
    kind: FactorKindId,
) -> Result<GatedFactor, LocalProtectionError> {
    gated_factor(
        access,
        environment.password_rule,
        Mode::PasswordAndFactor,
        Mode::PasswordAndFactor,
        kind,
        Purpose::Creation,
    )
}

/// A store that returns another value than the one it was given (ADR 0008
/// section 2.8 rule 2): a temporary failure with its own reason, never key
/// loss.
const ADAPTER_FAULT: LocalProtectionError =
    LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::AdapterFault));
