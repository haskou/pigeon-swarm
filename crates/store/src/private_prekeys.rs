// SPDX-License-Identifier: AGPL-3.0-only
//! The private halves of the prekeys a device published, kept next to its
//! device state (spec §3.2).
//!
//! One record, `prekeys.private.v1`, holds the whole set sealed under the root
//! key by `PrivatePrekeys::seal`. The seal binds the keys to the
//! device's registration id and device id, so a record moved to another row, or
//! an edited id, does not open. Without these keys nobody could open a session
//! with a published one-time prekey.
//!
//! **Replacing is a compare-and-swap.** [`keep`] writes the first set with
//! [`Database::put_if_absent`] and refuses a second one; [`keep_in`] does the
//! same inside a transaction, beside the writes that must stand or fall with it. A set that changes
//! (a spent one-time prekey removed) goes through [`replace`]: the
//! caller reads the record with [`load_with_seal`], which returns the open set
//! together with the exact sealed bytes it came from, changes the set, and
//! hands those bytes back as `expected_sealed`. The new set is written only if
//! the stored bytes are still exactly that, in one
//! `UPDATE ... WHERE value = <expected>` statement
//! ([`Database::replace_if`]). Two handles that read the same record and each
//! remove another key cannot both win: the loser gets
//! [`PrekeyError::PrivatePrekeysChanged`], nothing is written, and it reads
//! again, so it never drops the private keys the winner kept. A sealed record
//! has a fresh nonce on every seal, so the comparison is on the stored bytes,
//! not on a re-sealed copy.
//!
//! **The cap.** A device holds at most [`MAX_HELD_ONE_TIME_PREKEYS`] private
//! one-time prekeys (spec §4.5). [`ensure_room`] refuses a publication that
//! would go above it with [`PrekeyError::HeldPrekeysOverCap`]. Evicting old
//! keys to make room is a spec decision that is still open, so nothing is
//! evicted.
//!
//! **The retired pair.** [`drop_retired`] is the one place the retired signed
//! and Kyber prekeys and their seen base keys leave, together, in one
//! transaction (ADR 0014 section 2.6.1).
//!
//! **Errors.** A record that does not open because its registration id or
//! device id do not match is [`PrekeyError::PrivatePrekeysDoNotOpen`], not a
//! wrong password: the caller opens this record only after the device state
//! opened under the same root key, so the password is not in doubt. A record of
//! an unknown version or of a length the writer cannot produce keeps the
//! crypto facade's error ([`StoreError::Protection`]).

use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::prekeys::{MAX_HELD_ONE_TIME_PREKEYS, PrivatePrekeys, StaticPrekeyIds};
use pigeon_crypto::registration_id::RegistrationId;
use zeroize::Zeroizing;

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{PrekeyError, StoreError};
use crate::seen_base_keys;

/// The name of the record in the database.
const RECORD_NAME: &str = "prekeys.private.v1";

/// The private prekeys the profile holds for the device with `registration_id`
/// and `device_id`, or `None` when it holds none.
///
/// # Errors
///
/// [`PrekeyError::PrivatePrekeysDoNotOpen`] when the record was sealed for
/// another pair of ids (or edited), [`StoreError::Protection`] for any other
/// reason it does not open (format version, length, canonical form),
/// [`StoreError::Sqlite`].
pub fn load(
    database: &Database,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
) -> Result<Option<PrivatePrekeys>, StoreError> {
    Ok(load_with_seal(database, root_key, registration_id, device_id)?.map(|held| held.prekeys))
}

/// The private prekeys read from the record, with the exact sealed bytes they
/// were read from. No `Debug`, `Clone` or `Serialize`: the set zeroizes on drop
/// (the sealed bytes are ciphertext, wiped as well).
pub struct HeldPrekeys {
    /// The opened set.
    pub prekeys: PrivatePrekeys,
    /// The stored bytes, what [`replace`] takes as `expected_sealed`.
    pub sealed: Zeroizing<Vec<u8>>,
}

/// The private prekeys the profile holds, with the exact sealed bytes they were
/// read from, or `None` when it holds none. The bytes are what [`replace`]
/// takes as `expected_sealed`; they are read once, so the set and the bytes
/// always belong together.
///
/// # Errors
///
/// The same as [`load`].
pub fn load_with_seal(
    database: &Database,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
) -> Result<Option<HeldPrekeys>, StoreError> {
    let Some(sealed) = database.get(RECORD_NAME)? else {
        return Ok(None);
    };
    let prekeys = open_sealed(root_key, &sealed, registration_id, device_id)?;
    Ok(Some(HeldPrekeys { prekeys, sealed }))
}

/// Opens `sealed` for the device; an id mismatch is
/// [`PrekeyError::PrivatePrekeysDoNotOpen`].
fn open_sealed(
    root_key: &RootKey,
    sealed: &[u8],
    registration_id: RegistrationId,
    device_id: DeviceId,
) -> Result<PrivatePrekeys, StoreError> {
    PrivatePrekeys::open(root_key, sealed, registration_id, device_id).map_err(
        |error| match error {
            LocalProtectionError::WrongPasswordOrFactor => {
                StoreError::Prekey(PrekeyError::PrivatePrekeysDoNotOpen)
            }
            other => other.into(),
        },
    )
}

/// Seals `prekeys` under `root_key` and writes them as the profile's set,
/// only if it holds none yet.
///
/// # Errors
///
/// [`PrekeyError::PrivatePrekeysAlreadyHeld`] when a record is there (it is not
/// touched), [`StoreError::Protection`] when the set cannot be sealed (more
/// than the cap, a repeated id), [`StoreError::Sqlite`].
pub fn keep(
    database: &Database,
    root_key: &RootKey,
    prekeys: &PrivatePrekeys,
) -> Result<(), StoreError> {
    keep_with(database, root_key, prekeys)
}

/// As [`keep`], inside a [`Transaction`]: the first set is stored with the other
/// writes of the transaction or not at all. The refusal of a held set is the
/// same [`PrekeyError::PrivatePrekeysAlreadyHeld`], which the caller returns from
/// its closure to roll the transaction back, so a write made beside the keep
/// never outlives a set that was already held.
///
/// # Errors
///
/// As [`keep`].
pub fn keep_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    prekeys: &PrivatePrekeys,
) -> Result<(), StoreError> {
    keep_with(transaction, root_key, prekeys)
}

fn keep_with(
    writer: &impl RecordWriter,
    root_key: &RootKey,
    prekeys: &PrivatePrekeys,
) -> Result<(), StoreError> {
    let sealed = Zeroizing::new(prekeys.seal(root_key)?);
    if writer.put_if_absent(RECORD_NAME, &sealed)? {
        Ok(())
    } else {
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld))
    }
}

/// Seals `new_set` under `root_key` and writes it as the profile's set, only
/// if the stored record is still exactly `expected_sealed` (the bytes
/// [`load_with_seal`] returned), in one statement.
///
/// The sealed `new_set` is opened again for `registration_id` and `device_id`
/// before anything is written, so a set made for another device cannot replace
/// the record and lock the real one out. The cap on held one-time prekeys is
/// the one `PrivatePrekeys::seal` enforces; [`ensure_room`] still applies to a
/// caller that adds a publication.
///
/// # Errors
///
/// [`PrekeyError::PrivatePrekeysNotForThisDevice`] when `new_set` was made for
/// other ids; [`StoreError::Protection`] when it cannot be sealed (more than
/// the cap, a repeated id); [`PrekeyError::PrivatePrekeysChanged`] when the
/// stored record is no longer `expected_sealed`, or is gone (read again and
/// decide again; nothing was written); [`StoreError::Sqlite`].
pub fn replace(
    database: &Database,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
    expected_sealed: &[u8],
    new_set: &PrivatePrekeys,
) -> Result<(), StoreError> {
    replace_with(
        database,
        root_key,
        registration_id,
        device_id,
        expected_sealed,
        new_set,
    )
}

/// As [`replace`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all. A lost compare-and-swap is the same
/// [`PrekeyError::PrivatePrekeysChanged`], which the caller returns from its
/// closure to roll the transaction back.
///
/// # Errors
///
/// As [`replace`].
pub fn replace_in(
    transaction: &Transaction<'_>,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
    expected_sealed: &[u8],
    new_set: &PrivatePrekeys,
) -> Result<(), StoreError> {
    replace_with(
        transaction,
        root_key,
        registration_id,
        device_id,
        expected_sealed,
        new_set,
    )
}

fn replace_with(
    writer: &impl RecordWriter,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
    expected_sealed: &[u8],
    new_set: &PrivatePrekeys,
) -> Result<(), StoreError> {
    let sealed = Zeroizing::new(new_set.seal(root_key)?);
    open_sealed(root_key, &sealed, registration_id, device_id).map_err(|error| match error {
        StoreError::Prekey(PrekeyError::PrivatePrekeysDoNotOpen) => {
            StoreError::Prekey(PrekeyError::PrivatePrekeysNotForThisDevice)
        }
        other => other,
    })?;
    if writer.replace_if(RECORD_NAME, expected_sealed, &sealed)? {
        Ok(())
    } else {
        Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
    }
}

/// Wipes the retired signed and Kyber prekey pair once its grace period has
/// passed on `clock` (`PrivatePrekeys::drop_retired`, ADR 0014 section 2.6.1),
/// in one transaction: the set without the pair replaces the record it was read
/// from, and every seen base key of the pair is deleted. Returns the ids of the
/// wiped pair, or `None` when nothing was wiped (no record, no retired pair,
/// unstamped, or the grace not over on `clock`); then nothing is written.
///
/// # Errors
///
/// As [`load`] and [`replace`]; on any error nothing is written.
pub fn drop_retired(
    database: &Database,
    root_key: &RootKey,
    registration_id: RegistrationId,
    device_id: DeviceId,
    clock: &dyn Clock,
) -> Result<Option<StaticPrekeyIds>, StoreError> {
    database.transaction(|transaction| {
        let Some(sealed) = transaction.get(RECORD_NAME)? else {
            return Ok(None);
        };
        let mut prekeys = open_sealed(root_key, &sealed, registration_id, device_id)?;
        let Some(wiped) = prekeys.drop_retired(clock) else {
            return Ok(None);
        };
        replace_with(
            transaction,
            root_key,
            registration_id,
            device_id,
            &sealed,
            &prekeys,
        )?;
        seen_base_keys::delete_pair_in(transaction, wiped)?;
        Ok(Some(wiped))
    })
}

/// Checks that a device holding `held` private one-time prekeys can take
/// `requested` more without going above [`MAX_HELD_ONE_TIME_PREKEYS`].
///
/// # Errors
///
/// [`PrekeyError::HeldPrekeysOverCap`].
pub fn ensure_room(held: usize, requested: usize) -> Result<(), StoreError> {
    match held.checked_add(requested) {
        Some(total) if total <= MAX_HELD_ONE_TIME_PREKEYS => Ok(()),
        _ => Err(StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)),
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
        assert_eq!(
            ensure_room(60, 41),
            Err(StoreError::Prekey(PrekeyError::HeldPrekeysOverCap))
        );
        assert_eq!(
            ensure_room(usize::MAX, 1),
            Err(StoreError::Prekey(PrekeyError::HeldPrekeysOverCap))
        );
    }
}
