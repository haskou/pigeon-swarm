// SPDX-License-Identifier: AGPL-3.0-only
//! The fourth writer of the attempt list: it drops attempt names whose items the
//! credential store cannot be asked to remove, for the remove-anyway of a profile
//! (ADR 0008 section 2.10; spec section 3.15.7, the attempt list).
//!
//! An entry stays on the list until the store proves its item gone. When the store
//! cannot prove it, a remove-anyway confirmed by the user may still let some
//! attempts go, and the caller decides which `0x01` names qualify: this writer
//! takes no decision about boot or store. It holds what the caller cannot hold
//! alone: it judges the list on the disk, under the lock, so a superseded name is
//! never dropped (a `0x02` name may have protected a durable wrap) and a stale view
//! of the caller drops nothing.
//!
//! The rules, in order, each before the next:
//!
//! 1. the target must be the attempt list, else [`RemoveAnywayError::WrongTarget`]
//!    before any I/O;
//! 2. 1 to [`MAX_ATTEMPTS`] names, each of 1 to 4096 bytes and no two equal, else
//!    [`RemoveAnywayError::Malformed`] before any I/O;
//! 3. the file is read and decoded here, under the lock the target carries; a
//!    malformed file or one above the cap is [`RemoveAnywayError::Malformed`] and
//!    stays byte for byte, and no file is [`RemoveAnywayError::NotListed`];
//! 4. a name the list holds with origin `0x02` refuses the whole call with
//!    [`RemoveAnywayError::Superseded`], judged over every name before rule 5;
//!    nothing is written;
//! 5. a name the list does not hold refuses the whole call with
//!    [`RemoveAnywayError::NotListed`]; nothing is written;
//! 6. the named entries are dropped, the order and the origins of the rest kept,
//!    through the write the parent module shares with `retire_attempts`: the last
//!    entry takes the file and its temporaries with it, any other list goes through
//!    the atomic write (temporary file synced, renamed, directory synced). `Ok`
//!    comes only after that write returned.
//!
//! A refusal never writes, so a call that names one odd entry drops none of the
//! others. When a rule is unclear the call refuses and writes nothing.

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
/// [`RemoveAnywayError::WrongTarget`] or [`RemoveAnywayError::Malformed`] (names
/// outside their bounds) before any I/O; [`RemoveAnywayError::Malformed`] for a
/// list that is not canonical or above the cap, [`RemoveAnywayError::Superseded`]
/// and [`RemoveAnywayError::NotListed`], each with the file byte-equal;
/// [`RemoveAnywayError::Io`] when the read or the write failed, every entry kept.
pub fn remove_attempts_anyway(
    target: KeyFileTarget<'_>,
    names: &[KeyLocator],
) -> Result<(), RemoveAnywayError> {
    let (_lock, path) = target
        .into_attempt_list()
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
