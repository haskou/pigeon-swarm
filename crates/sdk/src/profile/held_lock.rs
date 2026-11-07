// SPDX-License-Identifier: AGPL-3.0-only
//! What a `Profile` holds of the single-open lock of its file (card PS-867,
//! holder decision SL-HOLD-PS867; review SL-PS862 F2, SL-HOLD865 finding E8).
//!
//! A product handle always holds the lock: an unlock stores a raised wrap under
//! it (ADR 0002 section 2.5), and a skipped raise leaves the wrap at old
//! parameters with no sign of it. So the handle that holds no lock exists only
//! in the build of the unit tests: `HeldLock::Shared` is the play of a second
//! process (`Profile::sharing_the_file`) and no other build has the variant.
//!
//! The enum has no methods and no derive, and every site uses an exhaustive
//! match with no wildcard arm: the work is in the `HeldLock::Held` arm, and
//! the test arm stores nothing, creates nothing and removes nothing.
//!
//! The constants below are the signature pin. They compile in every build and
//! none of them is under `cfg(test)`, so moving a site back to an optional lock
//! does not compile (`E0308`), and a `Shared` variant in a product build does
//! not either (`E0005`). They live in the crate because the items they name are
//! not reachable from a compile-fail crate.

use std::path::Path;

use pigeon_crypto::local_protection::UnlockedKind;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator};

use super::{
    Environment, Profile, ProfileError,
    key_protection::clean_up_key_store,
    key_unlock::{OpenedKeyFile, remove_other_locators, unlock},
};

/// The single-open lock as a `Profile` holds it.
pub(super) enum HeldLock {
    /// The lock of the profile file, held for as long as the handle lives.
    Held(ProfileLock),
    /// No lock: a unit test that plays a second process on the file. Stores no
    /// raised wrap, creates no profile, removes no file. Spelled with braces
    /// because `tools/refactor/loc.py` refuses `cfg(test)` on a unit variant.
    #[cfg(test)]
    Shared {},
}

/// Pin of the variants: `Held` is the only one in a product build, or this
/// pattern does not cover the type (`E0005`).
#[cfg(not(test))]
const _: fn(HeldLock) -> ProfileLock = |lock| {
    let HeldLock::Held(held) = lock;
    held
};

/// The signature of `key_unlock::unlock`, named because the bare function type
/// fails `clippy::type_complexity`.
type UnlockSignature = fn(
    &KeyFiles<'_>,
    &mut HeldLock,
    (&KeyFile, Option<&Locator>),
    &str,
    &Path,
    &Environment,
) -> Result<OpenedKeyFile, ProfileError>;

/// Pin of the unlock: it takes a `HeldLock`, never an optional lock.
const _: UnlockSignature = unlock;

/// Pin of the removal of stray locators: it takes a `HeldLock` too.
const _: fn(&KeyFiles<'_>, &mut HeldLock, Option<UnlockedKind>) = remove_other_locators;

/// Pin of the clean-up of an open (card PS-959, holder SL-HOLD-PS959-r3 6/8): it
/// takes a `HeldLock` too, never an optional lock.
const _: fn(&KeyFiles<'_>, &mut HeldLock, &Environment) = clean_up_key_store;

/// Pin of the field: a `Profile` keeps a `HeldLock`. Destructured with a
/// rename, because reading `_lock` trips `clippy::used_underscore_binding`.
const _: fn(Profile) -> HeldLock = |Profile { _lock: lock, .. }| lock;
