// SPDX-License-Identifier: AGPL-3.0-only
//! The grant to sign own `DeviceList`s (ADR 0028 section 2.2 rule 2, ADR 0025
//! LV15): one [`ListingGrant`] per act that proves the person is present at
//! this account, and at most [`MAX_LISTING_ATTEMPTS`] [`ListingUnit`]s out of it.
//!
//! The two acts are the password typed again at an open profile
//! ([`ListingGrant::of_password_unlock`]: a fresh unlock opens the sealed seed
//! of the profile) and the seed typed in full ([`ListingGrant::of_typed_seed`]).
//! Both bind the grant to the classical identity key of the seed they read. A
//! unit is spent by value by [`RecordSigner::own_device_list`], which refuses
//! a unit of another account before it signs, so one act of the person signs
//! at most [`MAX_LISTING_ATTEMPTS`] lists of the account it was made for.
//!
//! A grant and its units carry the act that minted them in their type
//! ([`PasswordAct`], [`TypedSeedAct`]), so the signer of own lists in
//! `pigeon-core` pairs each act only with the changes that act may sign.
//!
//! The fields are private and neither type has a derive, a `Default`, a
//! constructor or a `Serialize`: they are not `Clone`, `Copy`, `Debug` or
//! `Display`, are never stored and die with the process. They hold a public
//! key and a counter, no secret.
//!
//! [`RecordSigner::own_device_list`]: super::RecordSigner::own_device_list

use std::marker::PhantomData;

use thiserror::Error;

use crate::account::ACCOUNT_ID_LEN;
use crate::error::{CryptoError, LocalProtectionError, SeedError};
use crate::identity::IdentityPublicKey;
use crate::local_protection::Unlocked;
use crate::local_protection::seed_wrap::SealedSeed;
use crate::seed::Seed;

/// The most own `DeviceList`s one publication signs, whatever the operation
/// becomes on the way (ADR 0025 LV15): the units of one [`ListingGrant`].
pub const MAX_LISTING_ATTEMPTS: usize = 3;

/// The act of the person that minted a grant: [`PasswordAct`] or
/// [`TypedSeedAct`]. Sealed: no other crate adds an act.
#[expect(
    private_bounds,
    reason = "the sealed-trait pattern: another crate must not name or implement the supertrait"
)]
pub trait ListingAct: sealed::Sealed {}

/// The password typed again at an open profile
/// ([`ListingGrant::of_password_unlock`]). Uninhabited: a type marker only.
pub enum PasswordAct {}

/// The seed typed in full ([`ListingGrant::of_typed_seed`]). Uninhabited: a
/// type marker only.
pub enum TypedSeedAct {}

impl ListingAct for PasswordAct {}
impl ListingAct for TypedSeedAct {}

/// The seal of [`ListingAct`]: private, so only the two acts above implement it.
pub(crate) mod sealed {
    /// The supertrait of [`super::ListingAct`]: no type of another crate can
    /// implement it, so the two acts are the only ones.
    pub(crate) trait Sealed {}
}

impl sealed::Sealed for PasswordAct {}
impl sealed::Sealed for TypedSeedAct {}

/// Why a typed seed gave no grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TypedSeedGrantError {
    /// The typed seed is not a seed.
    #[error(transparent)]
    NotASeed(#[from] SeedError),
    /// The identity key of the seed cannot be derived.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// What lets the person's act `A` sign own `DeviceList`s: made by a fresh
/// password unlock or by a typed seed, bound to the classical identity key of
/// the seed, and good for [`MAX_LISTING_ATTEMPTS`] [`ListingUnit`]s of the same
/// act taken one at a time with [`ListingGrant::take`]. No counter is ever
/// raised again.
#[must_use = "a grant is the proof of one act of the person"]
pub struct ListingGrant<A: ListingAct> {
    identity: IdentityPublicKey,
    remaining: usize,
    act: PhantomData<A>,
}

/// The right to sign one own `DeviceList`: taken from a [`ListingGrant`] of
/// the act `A` and spent by value by the signer, bound to the account of the
/// grant.
#[must_use = "a unit is spent by the one list it signs"]
pub struct ListingUnit<A: ListingAct> {
    identity: IdentityPublicKey,
    act: PhantomData<A>,
}

impl<A: ListingAct> ListingGrant<A> {
    /// The one place that makes a grant. Private: the two acts below call it.
    const fn mint(identity: IdentityPublicKey) -> Self {
        Self {
            identity,
            remaining: MAX_LISTING_ATTEMPTS,
            act: PhantomData,
        }
    }

    /// Takes one unit of this grant: [`MAX_LISTING_ATTEMPTS`] times, then
    /// `None` for good.
    pub fn take(&mut self) -> Option<ListingUnit<A>> {
        self.remaining = self.remaining.checked_sub(1)?;
        Some(ListingUnit::mint(self.identity))
    }

    /// A grant of the act `A` for `identity`, as the tests of other crates
    /// play the act of the person for a fixed account. Test-only.
    #[cfg(any(test, feature = "test-support"))]
    pub const fn for_tests(identity: &IdentityPublicKey) -> Self {
        Self::mint(*identity)
    }
}

impl ListingGrant<PasswordAct> {
    /// The grant of a password typed again: `unlocked` is the fresh unlock of
    /// the key file of the profile, its root key opens `sealed` (the seed
    /// sealed for the account `account_id` the profile is bound to) and the
    /// grant is bound to the classical identity key of the seed it opened. The
    /// root key is wiped when this returns. The opened seed comes back so the
    /// caller can read the account from it and drop it.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the root key does
    /// not open `sealed` for `account_id` (another profile's key, an edited
    /// record); [`LocalProtectionError::Malformed`] when the plaintext is not
    /// the seed of that account; [`LocalProtectionError::Internal`] when its
    /// identity key cannot be derived. No error carries a seed byte.
    pub fn of_password_unlock(
        unlocked: Unlocked,
        sealed: &SealedSeed,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<(Seed, Self), LocalProtectionError> {
        let (root_key, _raised) = unlocked.into_parts_ungated();
        let seed = sealed.open(&root_key, account_id)?;
        let identity = identity_of(&seed).map_err(|_| LocalProtectionError::Internal)?;
        Ok((seed, Self::mint(identity)))
    }
}

impl ListingGrant<TypedSeedAct> {
    /// The grant of a seed the person typed in full (ADR 0001 section 2.2
    /// rules), bound to the classical identity key of that seed. The parsed
    /// seed comes back, for the account it derives.
    ///
    /// # Errors
    ///
    /// [`TypedSeedGrantError::NotASeed`] for text that is not a seed (a typo is one:
    /// nothing is minted); [`TypedSeedGrantError::Crypto`] when the identity key
    /// cannot be derived. The seed is wiped on every error.
    pub fn of_typed_seed(input: &str) -> Result<(Seed, Self), TypedSeedGrantError> {
        let seed = Seed::parse_typed(input)?;
        let identity = identity_of(&seed)?;
        Ok((seed, Self::mint(identity)))
    }
}

impl<A: ListingAct> ListingUnit<A> {
    /// The one place that makes a unit. Private: [`ListingGrant::take`] calls it.
    const fn mint(identity: IdentityPublicKey) -> Self {
        Self {
            identity,
            act: PhantomData,
        }
    }

    /// Spends the unit and gives the account it belongs to, as its classical
    /// identity key.
    pub(in crate::identity_records) fn into_identity(self) -> IdentityPublicKey {
        self.identity
    }
}

/// The classical identity public key of `seed`.
fn identity_of(seed: &Seed) -> Result<IdentityPublicKey, CryptoError> {
    seed.identity()?.public_key()
}
