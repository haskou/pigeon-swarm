// SPDX-License-Identifier: AGPL-3.0-only
//! The private halves of the prekeys a device published, kept next to its
//! device state (spec §3.2, PS-421).
//!
//! One record, `prekeys.private.v1`, holds the whole set sealed under the root
//! key by `PrivatePrekeys::seal` (PS-420). The seal binds the keys to the
//! device's registration id and device id, so a record moved to another row, or
//! an edited id, does not open. Without these keys nobody could open a session
//! with a published one-time prekey.
//!
//! **Write once, never replace.** The record is written with
//! [`Database::put_if_absent`], not [`Database::put`]. The held set also
//! carries private keys that senders may already be using, and the crypto
//! facade has no way yet to merge the new one-time prekeys of a second
//! publication into a held set. Replacing the record would drop the old private
//! keys without a trace, and two processes that both replace it would lose each
//! other's keys. So a second set is refused with
//! [`StoreError::PrivatePrekeysAlreadyHeld`] and the first one stays intact. A
//! `put` can replace the record once a merge exists in `pigeon-crypto`.
//!
//! **The cap.** A device holds at most [`MAX_HELD_ONE_TIME_PREKEYS`] private
//! one-time prekeys (spec §4.5). [`ensure_room`] refuses a publication that
//! would go above it with [`StoreError::HeldPrekeysOverCap`]. Evicting old
//! keys to make room is a spec decision that is still open, so nothing is
//! evicted.
//!
//! **Errors.** A record that does not open because its registration id or
//! device id do not match is [`StoreError::PrivatePrekeysDoNotOpen`], not a
//! wrong password: the caller opens this record only after the device state
//! opened under the same root key, so the password is not in doubt. A record of
//! an unknown version or of a length the writer cannot produce keeps the
//! crypto facade's error ([`StoreError::Protection`]).

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::prekeys::{MAX_HELD_ONE_TIME_PREKEYS, PrivatePrekeys};
use pigeon_crypto::registration_id::RegistrationId;

use crate::database::Database;
use crate::error::StoreError;

/// The name of the record in the database.
const RECORD_NAME: &str = "prekeys.private.v1";

/// The private prekeys the profile holds for the device with `registration_id`
/// and `device_id`, or `None` when it holds none.
///
/// # Errors
///
/// [`StoreError::PrivatePrekeysDoNotOpen`] when the record was sealed for
/// another pair of ids (or edited), [`StoreError::Protection`] for any other
/// reason it does not open (format version, length, canonical form),
/// [`StoreError::Sqlite`].
pub fn load(
    database: &Database,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
) -> Result<Option<PrivatePrekeys>, StoreError> {
    let Some(sealed) = database.get(RECORD_NAME)? else {
        return Ok(None);
    };
    PrivatePrekeys::open(root_key, &sealed, registration_id, device_id)
        .map(Some)
        .map_err(|error| match error {
            LocalProtectionError::WrongPasswordOrFactor => StoreError::PrivatePrekeysDoNotOpen,
            other => other.into(),
        })
}

/// Seals `prekeys` under `root_key` and writes them as the profile's set,
/// only if it holds none yet.
///
/// # Errors
///
/// [`StoreError::PrivatePrekeysAlreadyHeld`] when a record is there (it is not
/// touched), [`StoreError::Protection`] when the set cannot be sealed (more
/// than the cap, a repeated id), [`StoreError::Sqlite`].
pub fn keep(
    database: &Database,
    root_key: &RootKey,
    prekeys: &PrivatePrekeys,
) -> Result<(), StoreError> {
    let sealed = prekeys.seal(root_key)?;
    if database.put_if_absent(RECORD_NAME, &sealed)? {
        Ok(())
    } else {
        Err(StoreError::PrivatePrekeysAlreadyHeld)
    }
}

/// Checks that a device holding `held` private one-time prekeys can take
/// `requested` more without going above [`MAX_HELD_ONE_TIME_PREKEYS`].
///
/// # Errors
///
/// [`StoreError::HeldPrekeysOverCap`].
pub fn ensure_room(held: usize, requested: usize) -> Result<(), StoreError> {
    match held.checked_add(requested) {
        Some(total) if total <= MAX_HELD_ONE_TIME_PREKEYS => Ok(()),
        _ => Err(StoreError::HeldPrekeysOverCap),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_is_left_up_to_the_cap_and_not_beyond() {
        assert!(ensure_room(0, MAX_HELD_ONE_TIME_PREKEYS).is_ok());
        assert!(ensure_room(MAX_HELD_ONE_TIME_PREKEYS, 0).is_ok());
        assert!(ensure_room(60, 40).is_ok());
        assert_eq!(ensure_room(60, 41), Err(StoreError::HeldPrekeysOverCap));
        assert_eq!(
            ensure_room(usize::MAX, 1),
            Err(StoreError::HeldPrekeysOverCap)
        );
    }
}
