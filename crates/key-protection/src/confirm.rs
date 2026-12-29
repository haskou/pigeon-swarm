// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmation of the password of an open profile (spec section 3.2,
//! "Linking" step 2 and "Revoking a device"): the key file is read and unlocked
//! again on every call, so the root key held since the open is never a proof.

use std::path::Path;

use pigeon_crypto::{
    account::AccountId,
    identity_records::listing_grant::{ListingGrant, PasswordAct},
    kdf::RamPolicy,
    password::Password,
};
use pigeon_store::{
    account_binding::account_of_seed,
    database::Database,
    key_files::{KeyFiles, PlatformFiles},
};

use crate::{
    by_kind::unlock_root_key, error::KeyProtectionError, handle::seed::stored_records,
    held_lock::FileLock, password::password_text, ports::Ports,
};

/// Asks for the password again: derives the key of the key file at
/// `database_path` (Argon2id, ADR 0002) and checks that its root key opens the
/// seed sealed in `database`; returns the account the seed names. At the cost of
/// `ports`, like every other read of the key files of the profile. Nothing is
/// cleaned up, removed or stored here but the mark of a question to the security
/// chip, under `lock`, the lock the open profile holds.
///
/// The wrap that the password opened is the one of **this** profile only if its
/// root key opens the seed sealed in this profile's database. A key file copied
/// in from another profile, and a path that now leads to another file, open with
/// their own password and fail here, as a wrong password does (ADR 0002: one
/// error). The raised wrap, if any, is dropped; the root key zeroizes on drop.
///
/// The seed the root key opens is the root of the [`ListingGrant`] returned
/// with the account: the grant of this confirmation, bound to the identity
/// key of the seed, the only way a profile gets one from its password. The
/// seed itself is dropped (wiped) here.
///
/// # Errors
/// `PasswordEncoding`, `Password`, `Protection`, `Store`, `RecordMissing`,
/// `Crypto`.
pub fn confirm_password(
    database_path: &Path,
    database: &Database,
    password: &[u8],
    lock: &mut dyn FileLock,
    ports: &Ports<'_>,
) -> Result<(AccountId, ListingGrant<PasswordAct>), KeyProtectionError> {
    let typed = password_text(password)?;
    let password = Password::for_unlock(typed)?;
    let files = KeyFiles::with_kdf_cost(database_path, &PlatformFiles, ports.kdf_cost)?;
    let (key_file, locator) = files.read_for_unlock()?;
    // By the kind of the key file, as at an open (ADR 0008 section 2.7 rule 4):
    // a T0 or T1 profile confirms with the password and the factor.
    let unlocked = unlock_root_key(
        &files,
        lock,
        &key_file,
        locator.as_ref(),
        &password,
        RamPolicy::Checked,
        ports,
    )?;
    let (bound, sealed) = stored_records(database)?;
    let (seed, grant) = ListingGrant::of_password_unlock(unlocked, &sealed, &bound)?;
    Ok((account_of_seed(&seed)?, grant))
}
