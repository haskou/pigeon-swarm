// SPDX-License-Identifier: AGPL-3.0-only
//! The third writer of the attempt list: the name of a T1 item whose locator is
//! about to go, listed with origin `0x02` (ADR 0008 section 2.10), so the
//! clean-up of `pigeon-store` removes it and no item is left unnamed. The
//! rules, in order: the target is the attempt list
//! ([`RecordAttemptError::WrongTarget`]) and the name holds 1 to 4096 bytes
//! ([`RecordAttemptError::Malformed`]), both before any I/O; the file is read
//! and decoded here under the lock, a malformed one left byte for byte; a
//! `0x02` name is `Ok` with no write; a `0x01` name is rewritten in place to
//! `0x02` (required: the remove-anyway drops only `0x01` entries and must not
//! forget a name that protected a durable wrap); an unlisted name is appended,
//! unless the list holds [`MAX_ATTEMPTS`] ([`RecordAttemptError::Full`]). Only
//! the atomic write of this module writes, and `Ok` comes after it. The one
//! caller is `PlatformFiles` of `pigeon-store`, with a `SupersededName`. Notes:
//! ADR 0008 section 2.10.2, `attempt_list/superseded.rs`.

use super::{
    AttemptEntry, AttemptOrigin, MAX_ATTEMPTS, RecordAttemptError, is_a_valid_name_length,
    read_list, write_atomically_at,
};
use crate::key_files::KeyFileTarget;
use crate::keystore::KeyLocator;

#[cfg(test)]
mod tests;

/// Lists `name` with origin `0x02` in the attempt list `target` names, by the
/// rules of the module documentation. `target` must be the attempt list
/// (`SiblingFile::AttemptList`), checked before any I/O; the file is read and
/// decoded here, under the lock the target was minted from.
///
/// # Errors
///
/// [`RecordAttemptError::WrongTarget`] before any I/O; [`RecordAttemptError::Io`] of
/// kind `PermissionDenied` when the profile directory is no longer the one the lock
/// judged, and [`RecordAttemptError::Malformed`] (a name of 0 or more than 4096
/// bytes), both before the list is read; [`RecordAttemptError::Malformed`]
/// for a list that is not canonical or above the cap and [`RecordAttemptError::Full`]
/// for a new name in a full list, the file byte-equal; [`RecordAttemptError::Io`]
/// when the read or the atomic write failed, the file then unchanged. Never
/// [`RecordAttemptError::Duplicate`]: a listed name is the `Ok` of rule 4 or 5.
pub fn record_superseded_name(
    target: KeyFileTarget<'_>,
    name: &KeyLocator,
) -> Result<(), RecordAttemptError> {
    let (_lock, path) = target
        .into_attempt_list()?
        .ok_or(RecordAttemptError::WrongTarget)?;
    if !is_a_valid_name_length(name.bytes().len()) {
        return Err(RecordAttemptError::Malformed);
    }
    let mut list = read_list(&path)?.unwrap_or_default();
    let full = list.entries.len() >= MAX_ATTEMPTS;
    match list.entries.iter_mut().find(|entry| entry.name == *name) {
        Some(entry) if entry.origin == AttemptOrigin::SupersededLiveName => return Ok(()),
        Some(entry) => entry.origin = AttemptOrigin::SupersededLiveName,
        None if full => return Err(RecordAttemptError::Full),
        None => list.entries.push(AttemptEntry {
            origin: AttemptOrigin::SupersededLiveName,
            name: name.clone(),
        }),
    }
    write_atomically_at(&path, &list.encode())?;
    Ok(())
}
