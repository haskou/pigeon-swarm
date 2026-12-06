// SPDX-License-Identifier: AGPL-3.0-only
//! The fourth writer of the attempt list: it drops attempt names whose items
//! the credential store cannot be asked to remove, for the remove-anyway of a
//! profile (ADR 0008 section 2.10; spec section 3.15.7). The caller picks the
//! `0x01` names; this writer judges the list on disk, under the lock, so a
//! superseded name is never dropped. The rules, in order: the target is the
//! attempt list ([`RemoveAnywayError::WrongTarget`]); 1 to [`MAX_ATTEMPTS`]
//! distinct names of 1 to 4096 bytes ([`RemoveAnywayError::Malformed`]), both
//! before any I/O; the file read and decoded here, a malformed one left byte
//! for byte, no file [`RemoveAnywayError::NotListed`]; a `0x02` name refuses
//! the whole call ([`RemoveAnywayError::Superseded`]), then an unlisted one
//! ([`RemoveAnywayError::NotListed`]); then the named entries go through the
//! shared atomic write, and `Ok` only after it returned. A refusal never
//! writes. Notes: ADR 0008 section 2.10.2, `attempt_list/remove_anyway.rs`.

use std::io;

use super::{
    AttemptOrigin, MAX_ATTEMPTS, RecordAttemptError, is_a_valid_name_length, read_list,
    write_after_a_drop,
};
use crate::key_files::KeyFileTarget;
use crate::keystore::KeyLocator;

#[cfg(test)]
mod tests;

/// Why [`remove_attempts_anyway`] dropped nothing. Carries no name and no path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RemoveAnywayError {
    /// The target is not the attempt list; refused before any I/O.
    #[error("the target is not the attempt list")]
    WrongTarget,
    /// The names are outside their bounds (refused before any I/O), or the list on
    /// disk is not canonical or above the cap (kept byte for byte).
    #[error("the names or the attempt list are malformed")]
    Malformed,
    /// A name is listed with origin `0x02`; the file is unchanged.
    #[error("a name is listed as superseded")]
    Superseded,
    /// A name is not on the list, or there is no list; the file is unchanged.
    #[error("a name is not in the attempt list")]
    NotListed,
    /// The list could not be read or written; every entry is kept.
    #[error("the attempt list could not be read or written: {0:?}")]
    Io(io::ErrorKind),
}

/// Drops `names` from the attempt list `target` names, by the rules of the module
/// documentation. `target` must be the attempt list (`SiblingFile::AttemptList`),
/// checked before any I/O; the file is read and decoded here, under the lock the
/// target was minted from, never taken from the caller.
///
/// # Errors
///
/// [`RemoveAnywayError::WrongTarget`] before any I/O; [`RemoveAnywayError::Io`] of
/// kind `PermissionDenied` when the profile directory is no longer the one the lock
/// judged, and [`RemoveAnywayError::Malformed`] (names outside their bounds), both
/// before the list is read; [`RemoveAnywayError::Malformed`] for a
/// list that is not canonical or above the cap, [`RemoveAnywayError::Superseded`]
/// and [`RemoveAnywayError::NotListed`], each with the file byte-equal;
/// [`RemoveAnywayError::Io`] when the read or the write failed, every entry kept.
pub fn remove_attempts_anyway(
    target: KeyFileTarget<'_>,
    names: &[KeyLocator],
) -> Result<(), RemoveAnywayError> {
    let (_lock, path) = target
        .into_attempt_list()
        .map_err(|error| RemoveAnywayError::Io(error.kind()))?
        .ok_or(RemoveAnywayError::WrongTarget)?;
    if !is_a_valid_name_set(names) {
        return Err(RemoveAnywayError::Malformed);
    }
    let Some(mut list) = read_list(&path).map_err(read_error_of)? else {
        return Err(RemoveAnywayError::NotListed);
    };
    let names_a_superseded_entry = list.entries.iter().any(|entry| {
        entry.origin == AttemptOrigin::SupersededLiveName && names.contains(&entry.name)
    });
    if names_a_superseded_entry {
        return Err(RemoveAnywayError::Superseded);
    }
    if !names.iter().all(|name| list.lists(name)) {
        return Err(RemoveAnywayError::NotListed);
    }
    list.entries.retain(|entry| !names.contains(&entry.name));
    write_after_a_drop(&path, &list).map_err(|error| RemoveAnywayError::Io(error.kind()))
}

/// Rule 2: 1 to [`MAX_ATTEMPTS`] names, each of 1 to 4096 bytes, no two equal.
fn is_a_valid_name_set(names: &[KeyLocator]) -> bool {
    (1..=MAX_ATTEMPTS).contains(&names.len())
        && names
            .iter()
            .all(|name| is_a_valid_name_length(name.bytes().len()))
        && names
            .iter()
            .enumerate()
            .all(|(position, name)| names.iter().skip(position + 1).all(|other| other != name))
}

/// The answer of a failed read of rule 3. The read fails only as malformed or
/// with an I/O error; any other answer is read as malformed, so nothing is written.
const fn read_error_of(error: RecordAttemptError) -> RemoveAnywayError {
    match error {
        RecordAttemptError::Io(kind) => RemoveAnywayError::Io(kind),
        RecordAttemptError::WrongTarget
        | RecordAttemptError::Malformed
        | RecordAttemptError::Full
        | RecordAttemptError::Duplicate => RemoveAnywayError::Malformed,
    }
}
