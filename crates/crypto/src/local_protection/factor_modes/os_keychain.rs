// SPDX-License-Identifier: AGPL-3.0-only
//! Tier T1, kind `os-keychain` (ADR 0008 section 2.3 rules 3 and 7, section
//! 2.8 row `0x10`; ADR 0013 row 20; cards PS-211 and PS-973): the set-up of a
//! new root key ([`create_with_os_keychain`]) and the re-wrap of an existing
//! one onto T1 ([`rewrap_onto_os_keychain`]).
//!
//! T1 is the one kind whose factor input is made by `crypto`: a 32-byte value
//! that the platform store adapter only stores and loads (ADR 0008 section
//! 2.7 rule 3).
//!
//! Before either call, the caller asks the adapter for the name of the new
//! item ([`FactorSource::prepare_locator`]) and writes it to the durable
//! attempt list of the profile (`pigeon-store` `KeyFiles::record_attempt`,
//! card PS-967), which mints the [`RecordedAttempt`] the call takes by value
//! (card PS-966, holder SL-HOLD-PS966 H2). The attempt holds the profile lock
//! the list was written under. So every item the store may hold, also one
//! whose `CreateItem` answered past the bound and landed later, is named by a
//! record a later clean-up removes. Neither call makes a name or removes a
//! record: on success the attempt comes back with the wrap, and the caller
//! writes the locator and the key file from it (`KeyFiles::create_t1`, or
//! `KeyFiles::change_kind_to_t1` with the [`ExistingRootKeyT1Wrap`]), which
//! retires the record; on an error the attempt is dropped and the record
//! stays for the next clean-up ([`pigeon_platform::keystore::retires_the_record`]).
//!
//! The order of [`create_with_os_keychain`] is fixed:
//!
//! 1. the checks that need nothing made: a password built for a new wrap, an
//!    adapter of kind `os-keychain` (section 2.7 rule 4) and an attempt that
//!    names an item. T1 always has a password (section 2.3 rule 2), so the
//!    password is not optional here;
//! 2. the root key, hedged with the seed (ADR 0013 row 3);
//! 3. then the shared steps below, with the spec floor and `pinned` clear.
//!
//! The order of [`rewrap_onto_os_keychain`] (holder SL-HOLD-PS973 2/7, steps
//! s1 to s11) is in the module `rewrap`: the checks of step 1 and a
//! password-only current wrap, the proving open with the password, the check
//! that the root key opens the given database key, then the shared steps below
//! with the `m` and `pinned` of the current wrap, and the token.
//!
//! The shared steps, after the root key (one copy for both entry points):
//!
//! 1. the T1 value, hedged with the `HK` of that root key and the process
//!    context of its domain (ADR 0013 row 20 as amended by card PS-973), in
//!    the sealed [`T1Value`]; a clock that cannot be read draws nothing;
//! 2. an all-zero value is refused (ADR 0008 section 2.8 rule 2) before the
//!    adapter is called;
//! 3. [`FactorSource::create`] takes the attempt by value and stores the
//!    value under exactly its name; the value is dropped (and zeroized) right
//!    after. The attempt comes back only when the item was stored. A `create`
//!    error removes nothing: an item whose `CreateItem` answered past the
//!    bound can still land later (holder F1 of PS-966), and only the record
//!    finds it;
//! 4. the factor is read back twice through the gate of `factor_modes`
//!    (kind, presence report from the adapter, mode, then the factor; the two
//!    must be equal, section 2.8 rule 2) and must equal the factor of the
//!    value drawn in step 1 (a store that loses or replaces the value is an
//!    adapter fault, not a wrap that never opens again);
//! 5. the root key is wrapped under the password and that factor;
//! 6. on any failure of steps 4 or 5, the item stored in step 3 is removed
//!    again ([`FactorSource::remove`]), so a failed call leaves no T1 item
//!    (section 2.8 rule 2); a removal that fails, or does not retire the
//!    record, leaves the item to the next clean-up of the recorded name.
//!
//! Nothing is returned to store (no wrap, no attempt) on any error. Every
//! check before the shared step 3 fails before the adapter is asked to store
//! anything.

mod rewrap;
#[cfg(test)]
mod tests;

use pigeon_platform::keystore::{
    Created, FactorKind, FactorSource, FactorSourceError, KeyLocator, NewKey, RecordedAttempt,
    Removal, T1Value, TemporaryReason,
};

use super::{FactorAccess, GatedFactor, Purpose, gated_factor};
use crate::clock::Clock;
use crate::error::LocalProtectionError;
use crate::factor::{self, Factor, FactorError};
use crate::local_protection::database_key::WrappedDatabaseKey;
use crate::local_protection::engine::{self, Carried, Secrets};
use crate::local_protection::hedge_key::HedgeKey;
use crate::local_protection::mode::{FactorKindId, Mode};
use crate::local_protection::{RootKey, SeedHedge, UnlockEnvironment, WrappedRootKey};
use crate::password::Password;
use crate::random;
use crate::random::process_context::{PROCESS, ProcessState};
use crate::seed::Seed;

/// The T1 wrap of a profile's existing root key, and what it was checked
/// against (card PS-973, holder SL-HOLD-PS973 H7): the one input of
/// `pigeon-store` `KeyFiles::change_kind_to_t1`, which writes it only over the
/// key file whose wraps are byte-equal to [`Self::replaced`] and
/// [`Self::database_key`] (holder H8).
///
/// Minted only by [`rewrap_onto_os_keychain`], after the password opened
/// [`Self::replaced`] and its root key opened [`Self::database_key`]: no other
/// code, test or crate can make one (private fields, no constructor, no test
/// mint), copy one or show one (no `Clone`, `Default` or `Debug`). Not a
/// secret: it holds ciphertext and the recorded attempt, never a key.
#[must_use = "dropping the re-wrap drops its attempt: the stored item waits for the next clean-up"]
pub struct ExistingRootKeyT1Wrap<'lock> {
    /// The new wrap (kind `os-keychain`, the `m` and `pinned` of `replaced`).
    wrap: WrappedRootKey,
    /// The password-only wrap the password opened.
    replaced: WrappedRootKey,
    /// The wrapped database key the root key of `replaced` opened.
    database_key: WrappedDatabaseKey,
    /// The attempt whose name the T1 item was stored under.
    attempt: RecordedAttempt<'lock>,
}

impl ExistingRootKeyT1Wrap<'_> {
    /// The new T1 wrap of the root key, to store in the key file.
    #[must_use]
    pub const fn wrap(&self) -> &WrappedRootKey {
        &self.wrap
    }

    /// The password-only wrap the re-wrap opened: the key file it replaces
    /// must hold exactly these bytes.
    #[must_use]
    pub const fn replaced(&self) -> &WrappedRootKey {
        &self.replaced
    }

    /// The wrapped database key the root key opened: the key file must hold
    /// exactly these bytes, and keeps them.
    #[must_use]
    pub const fn database_key(&self) -> &WrappedDatabaseKey {
        &self.database_key
    }
}

impl<'lock> ExistingRootKeyT1Wrap<'lock> {
    /// The recorded attempt (and the profile lock it holds), for the writer of
    /// the locator and the key file; the wraps go with the token.
    #[must_use]
    pub fn into_attempt(self) -> RecordedAttempt<'lock> {
        self.attempt
    }
}

/// Sets up tier T1 (kind `os-keychain`) for a new root key protected by
/// `password` and the value that `source` stores under the name of `attempt`,
/// in the order of the module documentation. Returns the root key, its wrap
/// (kind `os-keychain`, mode password and factor) and the recorded attempt
/// whose name finds the credential-store item, for the caller to write the
/// locator and the key file from (ADR 0008 section 2.10, `KeyFiles::create_t1`);
/// the T1 value itself is only in the OS credential store. The
/// root key is hedged with `seed` and the process context read from `clock`
/// (ADR 0013 row 3), as in [`super::create_with_factor`], and the T1 value
/// with the process context of its own domain (row 20).
///
/// `attempt` is consumed: one record reaches one `create`, and it comes back
/// only with the wrap. On every error it is dropped, and its record stays in
/// the attempt list for the next clean-up.
///
/// # Errors
///
/// [`LocalProtectionError::PasswordNotForSet`] for a password not built by
/// [`Password::for_set`]; [`LocalProtectionError::Factor`] with
/// [`FactorError::Temporary`] and `WrongAdapter` for an adapter of another
/// kind, and with `AdapterFault` for an attempt whose locator is empty (it
/// names no item); all before the root key is made.
/// [`LocalProtectionError::Factor`] with `AdapterFault` for an all-zero T1
/// value (before the adapter stores it), a store that returns another value,
/// or two different read-backs; the adapter's own [`FactorError`] when it
/// cannot store or load (a `create` error removes nothing: the item may still
/// land); and as [`super::create_with_factor`] for the wrap. Every error after
/// `create` succeeded removes the stored item first (step 6); the error is the
/// set-up's, also when the removal fails. A store that answers with a
/// hardware key or with an attempt of another name is an adapter fault, and
/// the recorded name is removed again.
pub fn create_with_os_keychain<'lock>(
    password: &Password,
    source: &dyn FactorSource,
    attempt: RecordedAttempt<'lock>,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey, RecordedAttempt<'lock>), LocalProtectionError> {
    let kind = check_before_anything_is_made(password, source, &attempt)?;
    let context = PROCESS
        .next_context(random::ROOT_KEY_DOMAIN, clock)
        .map_err(|_| LocalProtectionError::Internal)?;
    let root_key = RootKey::generate(Some(SeedHedge { seed, context }));
    let inputs = T1Inputs {
        password,
        source,
        process: &PROCESS,
        clock,
        environment,
    };
    let target = WrapTarget {
        kind,
        carried: Carried::NEW,
    };
    let (wrapped, attempt) = store_value_and_wrap(&root_key, attempt, target, &inputs)?;
    Ok((root_key, wrapped, attempt))
}

/// Re-wraps the existing root key of a password-only profile onto tier T1
/// (card PS-973): proves `password` against `current`, checks that its root
/// key opens `database_key`, then stores a new T1 value under the name of
/// `attempt` through `source` and wraps the same root key under `password`
/// and that value, with the `m` and the authenticated `pinned` of `current`
/// (ADR 0002 sections 2.5 and 2.7), in the order of the module documentation.
/// No root key crosses this function in or out.
///
/// The result is the token `pigeon-store` `KeyFiles::change_kind_to_t1` takes;
/// the move onto T1 and the link of a new device (card PS-959) write their key
/// file from its wrap and its database key only. The T1 value is hedged with
/// the process context read from `clock` (ADR 0013 row 20), so two re-wraps
/// of one root key never draw the same value.
///
/// # Errors
///
/// Before any derivation: as the checks of [`create_with_os_keychain`], and
/// [`LocalProtectionError::InputsDoNotMatchMode`] when `current` is not a
/// password-only wrap of kind `none` (a T0, T1 or no-password wrap). Before
/// the store is asked: [`LocalProtectionError::WrongPasswordOrFactor`] for a
/// wrong password, [`LocalProtectionError::Kdf`] when the key cannot be
/// derived, [`LocalProtectionError::DatabaseKeyOfAnotherRootKey`] when
/// `database_key` does not open under the root key of `current`, and
/// [`LocalProtectionError::Internal`] when `clock` cannot be read. After that,
/// as [`create_with_os_keychain`]: the same store errors and the same undo.
pub fn rewrap_onto_os_keychain<'lock>(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    source: &dyn FactorSource,
    attempt: RecordedAttempt<'lock>,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) -> Result<ExistingRootKeyT1Wrap<'lock>, LocalProtectionError> {
    let inputs = T1Inputs {
        password,
        source,
        process: &PROCESS,
        clock,
        environment,
    };
    rewrap::rewrap(current, database_key, attempt, &inputs)
}

/// What the shared steps take from the caller of either entry point. The
/// process state is [`PROCESS`] in the product; a test passes its own, so it
/// knows the counter of the row 20 context (holder SL-HOLD-PS973 H4).
struct T1Inputs<'a, 'e> {
    password: &'a Password,
    source: &'a dyn FactorSource,
    process: &'a ProcessState,
    clock: &'a dyn Clock,
    environment: &'a UnlockEnvironment<'e>,
}

/// The kind of the new wrap and the `m` and `pinned` it carries.
#[derive(Clone, Copy)]
struct WrapTarget {
    kind: FactorKindId,
    carried: Carried,
}

/// The shared steps 1 to 6 of the module documentation, after the root key:
/// the one draw, the one `create`, the one read-back and the one undo of both
/// entry points (holder SL-HOLD-PS973 H3). Returns the new wrap and the
/// attempt the store handed back.
fn store_value_and_wrap<'lock>(
    root_key: &RootKey,
    attempt: RecordedAttempt<'lock>,
    target: WrapTarget,
    inputs: &T1Inputs<'_, '_>,
) -> Result<(WrappedRootKey, RecordedAttempt<'lock>), LocalProtectionError> {
    let (value, expected) = draw_value(root_key, inputs.process, inputs.clock)?;
    let name = attempt.locator().clone();
    let created = inputs
        .source
        .create(NewKey::Stored {
            attempt,
            value: &value,
        })
        .map_err(FactorError::from)?;
    drop(value);
    // A stored item comes back as the attempt it was stored under; anything
    // else breaks the port contract and the item is removed again.
    let attempt = match created {
        Created::Stored(attempt) if *attempt.locator() == name => attempt,
        Created::Stored(_) | Created::Hardware => {
            undo_create(inputs.source, &name);
            return Err(ADAPTER_FAULT);
        }
    };
    match finish(root_key, attempt.locator(), &expected, target, inputs) {
        Ok(wrapped) => Ok((wrapped, attempt)),
        Err(error) => {
            undo_create(inputs.source, &name);
            Err(error)
        }
    }
}

/// Shared steps 4 and 5: the read-back, the comparison, then the wrap.
fn finish(
    root_key: &RootKey,
    locator: &KeyLocator,
    expected: &Factor,
    target: WrapTarget,
    inputs: &T1Inputs<'_, '_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let gated = read_back(
        FactorAccess::new(inputs.source, locator),
        inputs.environment,
        target.kind,
    )?;
    if !gated.factor().same_as(expected) {
        return Err(ADAPTER_FAULT);
    }
    engine::wrap_root_key(
        root_key,
        &Secrets::PasswordAndFactor {
            password: inputs.password,
            factor: &gated,
        },
        target.kind,
        target.carried,
        inputs.environment,
    )
}

/// Shared step 6, on any failure after [`FactorSource::create`] succeeded:
/// the item just stored is removed, so a failed call leaves no T1 item (ADR
/// 0008 section 2.8 rule 2: "nothing is written (no wrap, no locator, no T1
/// item)"). No wrap or locator names the item yet, so this is not the
/// deletion that section 2.3 rule 1 forbids. If the store cannot remove it,
/// the call's own error is still the one returned: it says why the call
/// failed. The item is then named by the record of the attempt, which this
/// function never retires (holder SL-HOLD-PS966 H5: the record belongs to the
/// caller), so the next clean-up of the recorded name removes it.
fn undo_create(source: &dyn FactorSource, locator: &KeyLocator) {
    // Every outcome leaves the record to the caller: the clean-up decides
    // from its own removal whether to retire it. The match names every
    // outcome, so a new variant or error class has to be decided here
    // instead of being dropped.
    match source.remove(locator) {
        Ok(Removal::Deleted | Removal::AbsentFinal | Removal::AbsentPending)
        | Err(FactorSourceError::KeyLost(_) | FactorSourceError::Temporary(_)) => {}
    }
}

/// The checks that need no root key, no value and no adapter call but
/// [`FactorSource::kind`]. The (mode, kind) pair is checked by the gate of
/// the read-back before any factor call, and by the engine before it derives.
/// An attempt with an empty locator names no item: nothing could read it back
/// or remove it, so the store is never asked to create under it.
fn check_before_anything_is_made(
    password: &Password,
    source: &dyn FactorSource,
    attempt: &RecordedAttempt<'_>,
) -> Result<FactorKindId, LocalProtectionError> {
    if !password.is_for_set() {
        return Err(LocalProtectionError::PasswordNotForSet);
    }
    factor::require_kind(source, FactorKind::OsKeychain)?;
    if attempt.locator().bytes().is_empty() {
        return Err(ADAPTER_FAULT);
    }
    FactorKindId::from_byte(FactorKind::OsKeychain.id()).ok_or(LocalProtectionError::Internal)
}

/// Shared steps 1 and 2: the T1 value of ADR 0013 row 20,
/// `hedged(S = HK, X = empty, domain "pigeon.random.os-keychain-value.v1",
/// context = start time ‖ counter of that domain, L = 32)`, and the factor it
/// must read back as. One context per value, drawn from `process`; a clock
/// that cannot be read draws nothing. An all-zero value is refused by
/// [`factor::t1_factor`], before the caller hands the value to the adapter.
fn draw_value(
    root_key: &RootKey,
    process: &ProcessState,
    clock: &dyn Clock,
) -> Result<(T1Value, Factor), LocalProtectionError> {
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut value = T1Value::zeroed();
    process
        .hedged(
            random::OS_KEYCHAIN_VALUE_DOMAIN,
            hedge_key.expose(),
            clock,
            value.bytes_mut(),
        )
        .map_err(|_| LocalProtectionError::Internal)?;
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

/// Shared step 4: the factor of the stored value, read back twice.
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
/// section 2.8 rule 2): a temporary failure, never key loss.
const ADAPTER_FAULT: LocalProtectionError =
    LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::AdapterFault));
