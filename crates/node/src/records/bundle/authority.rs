// SPDX-License-Identifier: AGPL-3.0-only
//! The re-check of a writer's authority inside the write transaction (PS-370;
//! the PS-351 review, F1).
//!
//! A bundle or a batch is authorized **before** the store's transaction opens
//! (two stores that lock each other would wait for each other). A revocation
//! that commits in that window, and a new holder of the same device id that
//! writes after it, would otherwise let the old, authorized write reach
//! `BEGIN IMMEDIATE` last and replace the new holder's row or floor. So the
//! transaction asks again, through its own connection, from the join stored in
//! the same file: the keys of the account are still the ones the record was
//! verified under, and the writer is still the active holder of the device id.

use pigeon_crypto::error::DirectoryError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use rusqlite::Connection;

use crate::records::RecordStoreError;
use crate::records::device_list::active_device_in;
use crate::records::identity_doc::{KeyCheck, check_keys};
use crate::records::refusal::Refusal;

/// `None` when `keys` are still the account's and `writer` is still the active
/// holder of its device id, as `connection` (the open write transaction) sees
/// them; otherwise the refusal to answer, with nothing stored.
///
/// # Errors
/// [`RecordStoreError`] when the database fails or the stored join or document
/// cannot be trusted (the write is refused with that error).
pub(super) fn confirm(
    connection: &Connection,
    keys: &AccountKeys,
    writer: &RemoteDevice,
) -> Result<Option<Refusal>, RecordStoreError> {
    match check_keys(connection, keys)? {
        KeyCheck::Current => {}
        KeyCheck::AccountRemoved => return Ok(Some(Refusal::UnknownAccount)),
        // Only the ML-DSA key can differ (the identity key hashes to the
        // account): what was checked is not about the account as it is now.
        KeyCheck::KeysReplaced => {
            return Ok(Some(Refusal::Invalid(DirectoryError::InvalidSignature)));
        }
    }
    let holder = active_device_in(connection, keys.account_id(), writer.device_id())?;
    Ok(if holder == Some(*writer) {
        None
    } else {
        Some(Refusal::DeviceNotActive)
    })
}
