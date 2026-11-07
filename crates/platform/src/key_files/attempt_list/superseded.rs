// SPDX-License-Identifier: AGPL-3.0-only
//! The third writer of the attempt list: the name of a T1 item whose locator is
//! about to go, listed with origin `0x02` (ADR 0008 section 2.10 "[PS-843]
//! Superseded names"; card PS-843, holder SL-HOLD-PS843-r2 notes 2/6 W1 and 7/6).
//!
//! A locator of kind `0x10` that no longer opens the profile (a stray of a crash,
//! or the old locator of a kind change away from T1) still names an item in the
//! credential store. Before that file is removed, its name goes on the list, so
//! the clean-up of `pigeon-store` removes the item and no item is ever left that
//! nothing names (holder 3/6, the invariant).
//!
//! The rules, in order, each before the next:
//!
//! 1. the target must be the attempt list, else [`RecordAttemptError::WrongTarget`]
//!    before any I/O;
//! 2. the name must hold 1 to 4096 bytes, else [`RecordAttemptError::Malformed`]
//!    before any I/O;
//! 3. the file is read and decoded here, under the lock the target carries; a
//!    malformed file or one above the cap is [`RecordAttemptError::Malformed`] and
//!    stays byte for byte;
//! 4. a name already listed with origin `0x02` is `Ok` with no write;
//! 5. a name listed with origin `0x01` is rewritten in place to `0x02`, its
//!    position kept, also in a full list. The rewrite is required: a T1 creation
//!    whose final drop failed leaves its live name as `0x01`, and after a later
//!    change away that name protected a durable wrap, so the remove-anyway of card
//!    PS-969, which drops only `0x01` entries, must not be able to forget it;
//! 6. a name not listed is appended with `0x02`, unless the list already holds
//!    [`MAX_ATTEMPTS`] entries ([`RecordAttemptError::Full`], file byte-equal).
//!
//! The write goes only through the atomic write of this module (temporary file
//! synced, renamed, directory synced), and `Ok` comes only after it returned. The
//! caller decides that the name is superseded: in `pigeon-store` the one caller is
//! `PlatformFiles`, handed a `SupersededName` that only the store helper that reads
//! the locator of kind `0x10` mints (holder 2/6 W2).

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
/// [`RecordAttemptError::WrongTarget`] or [`RecordAttemptError::Malformed`] (a name
/// of 0 or more than 4096 bytes) before any I/O; [`RecordAttemptError::Malformed`]
/// for a list that is not canonical or above the cap and [`RecordAttemptError::Full`]
/// for a new name in a full list, the file byte-equal; [`RecordAttemptError::Io`]
/// when the read or the atomic write failed, the file then unchanged. Never
/// [`RecordAttemptError::Duplicate`]: a listed name is the `Ok` of rule 4 or 5.
pub fn record_superseded_name(
    target: KeyFileTarget<'_>,
    name: &KeyLocator,
) -> Result<(), RecordAttemptError> {
    let (_lock, path) = target
        .into_attempt_list()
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
