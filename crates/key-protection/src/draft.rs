// SPDX-License-Identifier: AGPL-3.0-only
//! The keys of the draft of a new device (ADR 0025 section 2.8.5): a root key
//! with a password-only wrap, the database key sealed under it, and the device
//! key, all in memory. The draft holds no credential-store item and no key of the
//! security chip: a link on T0 or T1 re-wraps the root key at its activation
//! ([`begin_linked`](crate::set_up::begin_linked)).

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    local_protection::{
        WrappedRootKey,
        database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key},
        protection::Protection,
    },
    password::Password,
    seed::Seed,
};
use pigeon_platform::clock::SystemClock;

use crate::{
    error::KeyProtectionError, handle::RootKeyHandle, ports::Ports, set_up::draft_root_key,
};

/// The keys of a new device's draft.
pub struct Draft {
    /// The root key of the draft, behind its handle.
    pub key: RootKeyHandle,
    /// The password-only wrap of the root key.
    pub wrapped_root_key: WrappedRootKey,
    /// The protection of that wrap.
    pub protection: Protection,
    /// The key of the draft's database.
    pub database_key: DatabaseKey,
    /// The database key wrapped under the root key.
    pub wrapped_database_key: WrappedDatabaseKey,
    /// The permanent device key of the draft, hedged under the root key.
    pub device_key: DeviceAuthKey,
}

/// Makes the keys of a draft for the account of `seed`, protected by
/// `password`. Argon2id at the spec floor: about a second and 256 MiB (ADR
/// 0002). Password only: the draft holds no item of the credential store and no key
/// of the security chip.
///
/// The device key is hedged with the system clock, not the clock of `ports`: the
/// clock of `ports` is the one the root key hedge reads, so a failing wall clock
/// shows as the refusal of the root key, never as this key's.
///
/// # Errors
/// `Password` when the password cannot be set, `Protection` when the root key or
/// the database key cannot be made, `Crypto` when the device key cannot be.
pub fn new_draft(
    password: &str,
    seed: &Seed,
    ports: &Ports<'_>,
) -> Result<Draft, KeyProtectionError> {
    let password = Password::for_set(password)?;
    let (root_key, wrapped_root_key, protection) = draft_root_key(&password, seed, ports)?;
    let (database_key, wrapped_database_key) = create_database_key(&root_key)?;
    // Hedged: the profile is unlocked here, so the hedge key is in hand, and the
    // process context keeps a second draft's key distinct from the first one's
    // under the same seed (ADR 0013 row 9).
    let device_key = DeviceAuthKey::generate_hedged(&root_key, &SystemClock)?;
    Ok(Draft {
        key: RootKeyHandle::new(root_key),
        wrapped_root_key,
        protection,
        database_key,
        wrapped_database_key,
        device_key,
    })
}
