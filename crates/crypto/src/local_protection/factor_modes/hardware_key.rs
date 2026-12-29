// SPDX-License-Identifier: AGPL-3.0-only
//! The set-up of a hybrid hardware key (ADR 0008 sections 2.3 and 2.8): a new
//! root key under a new key ([`create_with_new_hardware_key`]), and an existing
//! one moved onto a new key ([`rewrap_onto_new_hardware_key`], for the link of a
//! new device).
//!
//! The order is fixed: every check that needs no key; for an existing root key
//! the proving open with the password, then its database key; the chip makes one
//! key; this crate encapsulates to the public key it returned; the locator with
//! its check; the
//! chip is asked for the factor twice, and each time its ML-KEM half must be the
//! encapsulated secret; the two factors must be equal; then the wrap. The caller
//! gets the locator only with the wrap: on any error nothing is there to store.

#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod opening_tests;
#[cfg(test)]
mod real_chip_tests;
#[cfg(test)]
mod refusal_tests;
#[cfg(test)]
mod tests;

use pigeon_crypto_primitives::factor::hybrid;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_keys::kem::{KemPublicKey, ML_KEM_1024_KEY_TYPE, encapsulate};
use pigeon_platform::keystore::hybrid::{CHECK_LEN, HybridLocator};
use pigeon_platform::keystore::{FactorSource, KeyLocator, TemporaryReason};

use super::existing_root_key::open_existing_root_key;
use super::{FactorAccess, GatedFactor, Purpose, gated_factor};
use crate::clock::Clock;
use crate::error::LocalProtectionError;
use crate::factor::{self, FactorError};
use crate::local_protection::database_key::WrappedDatabaseKey;
use crate::local_protection::engine::{self, Secrets};
use crate::local_protection::mode::{FactorKindId, Mode};
use crate::local_protection::protection::Protection;
use crate::local_protection::{RootKey, SeedHedge, UnlockEnvironment, WrappedRootKey};
use crate::password::Password;
use crate::random::AbortingRng;
use crate::random::process_context::{Counted, PROCESS};
use crate::seed::Seed;

/// The wrap of a profile's existing root key under a new hardware key, and what
/// it was checked against.
///
/// Minted only by [`rewrap_onto_new_hardware_key`], after the password opened
/// [`Self::replaced`] and its root key opened [`Self::database_key`]: private
/// fields, no constructor, no `Clone`, `Default` or `Debug`. Not a secret: it
/// holds ciphertext and the state that finds the key, never a key.
#[must_use = "dropping it drops the only state that finds the new hardware key"]
pub struct ExistingRootKeyHardwareWrap {
    /// The new wrap (the `m` and `pinned` of `replaced`).
    wrap: WrappedRootKey,
    /// The password-only wrap the password opened.
    replaced: WrappedRootKey,
    /// The wrapped database key the root key of `replaced` opened.
    database_key: WrappedDatabaseKey,
    /// The state that finds the new key.
    locator: KeyLocator,
}

impl ExistingRootKeyHardwareWrap {
    /// The new wrap of the root key, to store in the key file.
    #[must_use]
    pub const fn wrap(&self) -> &WrappedRootKey {
        &self.wrap
    }

    /// The password-only wrap that was opened: the key file to replace must hold
    /// exactly these bytes.
    #[must_use]
    pub const fn replaced(&self) -> &WrappedRootKey {
        &self.replaced
    }

    /// The wrapped database key the root key opened, which the key file keeps.
    #[must_use]
    pub const fn database_key(&self) -> &WrappedDatabaseKey {
        &self.database_key
    }

    /// The locator of the new key, to store in its locator file.
    #[must_use]
    pub const fn locator(&self) -> &KeyLocator {
        &self.locator
    }
}

/// Makes a hardware key through `source` and a new root key protected by
/// `password` and that key, in the order of the module documentation. Returns
/// the root key, its wrap, the [`Protection`] of the wrap and the locator to
/// store. The root key is hedged with `seed` and the process context read from
/// `clock`, as in [`super::create_with_factor`].
///
/// # Errors
///
/// [`LocalProtectionError::PasswordNotForSet`] for a password not built by
/// [`Password::for_set`], and [`LocalProtectionError::Factor`] with
/// `WrongAdapter` for a source whose kind is not a hybrid one, both before a key
/// is made; [`LocalProtectionError::Factor`] with `AdapterFault` for a key file
/// that is empty or above its limit, a public key that is not canonical, a half
/// that [`crate::factor`] refuses, an ML-KEM half that is not the encapsulated
/// secret, or two different factors; the chip's own error; and as
/// [`super::create_with_factor`] for the wrap.
pub fn create_with_new_hardware_key(
    password: &Password,
    source: &dyn FactorSource,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
    _charter: &KeyProtectionCharter,
) -> Result<(RootKey, WrappedRootKey, Protection, KeyLocator), LocalProtectionError> {
    create_with_new_hardware_key_ungated(password, source, seed, clock, environment)
}

/// [`create_with_new_hardware_key`] without the charter, for the code of
/// this crate and its unit tests.
pub(crate) fn create_with_new_hardware_key_ungated(
    password: &Password,
    source: &dyn FactorSource,
    seed: &Seed,
    clock: &dyn Clock,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey, Protection, KeyLocator), LocalProtectionError> {
    let kind = check_before_a_key_is_made(password, source)?;
    let context = PROCESS
        .next_context(Counted::RootKey, clock)
        .map_err(|_| LocalProtectionError::Internal)?;
    let (factor, locator) = make_key(source, kind, environment)?;
    let secrets = Secrets::PasswordAndFactor {
        password,
        factor: &factor,
    };
    let hedge = SeedHedge { seed, context };
    let (root_key, wrap) = engine::create_with(&secrets, kind, Some(hedge), environment)?;
    let protection = Protection::of_verified(&wrap.0);
    Ok((root_key, wrap, protection, locator))
}

/// Makes a hardware key through `source` and wraps the existing root key of a
/// password-only profile under `password` and that key, with the `m` and the
/// authenticated `pinned` of `current` (ADR 0002 sections 2.5 and 2.7). No root
/// key crosses this function in or out.
///
/// # Errors
///
/// Before a key is made: as [`create_with_new_hardware_key`];
/// [`LocalProtectionError::InputsDoNotMatchMode`] when `current` is not a
/// password-only wrap of kind `none`;
/// [`LocalProtectionError::WrongPasswordOrFactor`] for a wrong password;
/// [`LocalProtectionError::DatabaseKeyOfAnotherRootKey`] when `database_key`
/// does not open under the root key of `current`. After that, as
/// [`create_with_new_hardware_key`].
pub fn rewrap_onto_new_hardware_key(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    source: &dyn FactorSource,
    environment: &UnlockEnvironment<'_>,
    _charter: &KeyProtectionCharter,
) -> Result<ExistingRootKeyHardwareWrap, LocalProtectionError> {
    rewrap_onto_new_hardware_key_ungated(current, database_key, password, source, environment)
}

/// [`rewrap_onto_new_hardware_key`] without the charter, for the code of
/// this crate and its unit tests.
pub(crate) fn rewrap_onto_new_hardware_key_ungated(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    source: &dyn FactorSource,
    environment: &UnlockEnvironment<'_>,
) -> Result<ExistingRootKeyHardwareWrap, LocalProtectionError> {
    let kind = check_before_a_key_is_made(password, source)?;
    let (root_key, carried) = open_existing_root_key(current, database_key, password, environment)?;
    let (factor, locator) = make_key(source, kind, environment)?;
    let secrets = Secrets::PasswordAndFactor {
        password,
        factor: &factor,
    };
    let wrap = engine::wrap_root_key(&root_key, &secrets, kind, carried, environment)?;
    Ok(ExistingRootKeyHardwareWrap {
        wrap,
        replaced: current.clone(),
        database_key: database_key.clone(),
        locator,
    })
}

/// The checks that need no key: a password for a new wrap and a source of a
/// hybrid kind, which is the kind of the wrap.
fn check_before_a_key_is_made(
    password: &Password,
    source: &dyn FactorSource,
) -> Result<FactorKindId, LocalProtectionError> {
    if !password.is_for_set() {
        return Err(LocalProtectionError::PasswordNotForSet);
    }
    let kind = source.kind();
    if !factor::is_hybrid(kind) {
        return Err(temporary(TemporaryReason::WrongAdapter));
    }
    FactorKindId::from_byte(kind.id()).ok_or(LocalProtectionError::Internal)
}

/// The check of the body of a hybrid locator payload, for a reader of such a
/// payload outside this crate (ADR 0008 section 2.10). It finds damage and
/// proves no origin.
#[must_use]
pub fn locator_check(body: &[u8]) -> [u8; CHECK_LEN] {
    hybrid::locator_check(body)
}

/// Makes the key and its locator and proves it: the factor comes back only when
/// the chip gave it twice from the secret encapsulated here (ADR 0008 section
/// 2.8 rule 2). No locator the caller holds is read, so nothing is ever wrapped
/// under a planted ciphertext.
fn make_key(
    source: &dyn FactorSource,
    kind: FactorKindId,
    environment: &UnlockEnvironment<'_>,
) -> Result<(GatedFactor, KeyLocator), LocalProtectionError> {
    let key = source.create_hybrid().map_err(FactorError::from)?;
    let serialized = [&[ML_KEM_1024_KEY_TYPE], key.kem_public_key.as_slice()].concat();
    let public = KemPublicKey::from_serialized(&serialized)
        .map_err(|_| temporary(TemporaryReason::AdapterFault))?;
    let (ciphertext, encapsulated) =
        encapsulate(&public, &mut AbortingRng).map_err(|_| LocalProtectionError::Internal)?;
    let locator = HybridLocator::encode(
        &ciphertext,
        &key.ecdh_key_file,
        &key.kem_key_file,
        hybrid::locator_check,
    )
    .map_err(FactorError::from)?;
    let factor = gated_factor(
        FactorAccess::new(source, &locator),
        environment.password_rule,
        Mode::PasswordAndFactor,
        Mode::PasswordAndFactor,
        kind,
        Purpose::HybridCreation(&encapsulated),
    )?;
    Ok((factor, locator))
}

/// A failure of the chip or its adapter that is no key loss.
const fn temporary(reason: TemporaryReason) -> LocalProtectionError {
    LocalProtectionError::Factor(FactorError::Temporary(reason))
}
