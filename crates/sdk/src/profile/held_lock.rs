// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: each pin is a compile-time contract.
//!
//! What a `Profile` holds of the single-open lock of its file. A product handle
//! always holds it: an unlock stores a raised wrap under it (ADR 0002 section
//! 2.5), and a skipped raise would leave old parameters unseen. The handle
//! without the lock exists only in the unit-test build (`HeldLock::Shared`, the
//! play of a second process); the enum has no methods or derive and every site
//! matches it exhaustively. The constants below are the signature pin: none is
//! under `cfg(test)`, so an optional lock or a product `Shared` does not
//! compile (`E0308`, `E0005`); they live in the crate because a compile-fail
//! crate cannot reach them.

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

/// Pin of the unlock: it takes a `HeldLock`, never an optional lock. A `let`
/// statement, the one kind a pinned lint-suppression site admits for a
/// method; it comes before the pin under `cfg(not(test))`, so its owner path
/// is the same in every build.
const _: () = {
    #[expect(
        clippy::disallowed_methods,
        reason = "lifecycle set: names the unlock, which returns the root key, only to pin its signature (ADR 0028 section 2.5.5, holder 2)"
    )]
    let _: UnlockSignature = unlock;
};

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
    &KeyFile,
    Option<&Locator>,
    &str,
    &Path,
    &Environment,
) -> Result<OpenedKeyFile, ProfileError>;

/// Pin of the removal of stray locators: it takes a `HeldLock` too.
const _: fn(&KeyFiles<'_>, &mut HeldLock, Option<UnlockedKind>) = remove_other_locators;

/// Pin of the clean-up of an open: it
/// takes a `HeldLock` too, never an optional lock.
const _: fn(&KeyFiles<'_>, &mut HeldLock, &Environment) = clean_up_key_store;

/// Pin of the field: a `Profile` keeps a `HeldLock`. Destructured with a
/// rename, because reading `_lock` trips `clippy::used_underscore_binding`.
const _: fn(Profile) -> HeldLock = |Profile { _lock: lock, .. }| lock;
