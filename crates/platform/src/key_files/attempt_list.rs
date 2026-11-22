// SPDX-License-Identifier: AGPL-3.0-only
//! The durable list of T1 set-up attempts, `<db>.t1-attempts` (ADR 0008 section
//! 2.10, spec section 3.3; card PS-967, holder SL-HOLD-PS967 notes 1/6, 2/6 and
//! 7/6).
//!
//! A T1 item is created only under a name already on this list, so an item whose
//! `CreateItem` answered past the bound and landed later is still named by a
//! record a later clean-up removes (holder SL-HOLD-PS966 F1, F2). This module owns
//! the one format of the list and its only four writers:
//!
//! - [`record_attempt`] appends the name of a [`PreparedLocator`] and, only after
//!   the atomic write returned (temporary file synced, renamed, directory synced),
//!   mints the [`RecordedAttempt`] that owns the name and the borrow of the profile
//!   lock the list was written under (holder T1, T5). It is the one place the
//!   struct literal of an attempt exists, so no adapter and no other crate can make
//!   one;
//! - [`retire_attempts`] drops exactly the names it is given and removes the file,
//!   with its temporaries, when the last entry goes;
//! - [`record_superseded_name`] lists the name of a T1 locator that is about to go with origin
//!   `0x02`, or rewrites its `0x01` entry to `0x02` in place (child module `superseded`);
//! - [`remove_attempts_anyway`] drops `0x01` names for a confirmed remove-anyway and refuses
//!   any `0x02` or unlisted name (child module `remove_anyway`).
//!
//! All four read and decode the file themselves under the lock and take no list from
//! the caller, so a stale or empty list in memory can never overwrite a pending
//! entry (holder T4). The raw mutators of this crate refuse a target of the list
//! (`KeyFileTarget::into_path`).
//!
//! **Why the format is here.** Every other format of a profile belongs to
//! `pigeon-store` or `pigeon-crypto`; this one is the exception, because the mint
//! must follow the durable write of exactly these bytes (holder 2/6).
//!
//! **Layout v1** (not hashed, not signed; one encoding, every other form refused):
//!
//! ```text
//! version 0x01 ‖ count u8 in 1..=8 ‖ count × (origin u8 ‖ length u16 BE in 1..=4096 ‖ name)
//! ```
//!
//! `origin` is `0x01` for an attempt ([`record_attempt`]) or `0x02` for a
//! superseded live name ([`record_superseded_name`], card PS-843: the stray T1
//! locator found after an unlock under another kind, and the old T1 locator of a
//! kind change away from T1 or of a stale stray before a move onto T1). Count 0 is refused:
//! an empty list is no file. Two entries with equal names, an unknown origin, a
//! truncated entry and a byte after the last entry are refused too. Entries keep
//! their append order, oldest first. The whole file is read with a cap of
//! [`ATTEMPT_LIST_MAX_LEN`] bytes before it is parsed, and the count is checked
//! before any entry is read. A malformed file is never rewritten: both writers
//! fail and leave it byte for byte (holder SL-HOLD-PS966 H9).

use std::fmt;
use std::io;
use std::path::Path;

use super::{KeyFileTarget, ReadError, read_bounded, remove_at, temporaries, write_atomically_at};
use crate::keystore::{KeyLocator, PreparedLocator};
use crate::profile_lock::ProfileLock;

mod remove_anyway;
mod superseded;
#[cfg(test)]
mod tests;

pub use remove_anyway::{RemoveAnywayError, remove_attempts_anyway};
pub use superseded::record_superseded_name;

/// The format version of the list.
const VERSION: u8 = 0x01;
/// The most entries one profile keeps (spec section 3.3, user decision 2026-11-05):
/// with a full list a new T1 set-up is a temporary failure until a clean-up
/// retires an entry.
pub const MAX_ATTEMPTS: usize = 8;
/// The longest name of an entry: the locator cap of ADR 0008 section 2.10.
const MAX_NAME_LEN: usize = 4096;
/// Origin byte and the two length bytes before the name of an entry.
const ENTRY_HEADER_LEN: usize = 3;
/// The largest valid list: version, count, and [`MAX_ATTEMPTS`] entries of the
/// longest name (holder SL-HOLD-PS967 2/6).
pub const ATTEMPT_LIST_MAX_LEN: usize = 2 + MAX_ATTEMPTS * (ENTRY_HEADER_LEN + MAX_NAME_LEN);
const _: () = assert!(ATTEMPT_LIST_MAX_LEN == 32_794);

/// Who wrote an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOrigin {
    /// A set-up attempt, written by [`record_attempt`] (byte `0x01`).
    Attempt,
    /// A T1 name whose locator went or is about to go (byte `0x02`), written only
    /// by [`record_superseded_name`] (card PS-843). Never dropped by a
    /// remove-anyway (binding row of card PS-969).
    SupersededLiveName,
}

impl AttemptOrigin {
    const fn byte(self) -> u8 {
        match self {
            Self::Attempt => 0x01,
            Self::SupersededLiveName => 0x02,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Attempt),
            0x02 => Some(Self::SupersededLiveName),
            _ => None,
        }
    }
}

/// One entry of the list: a name a T1 item may exist under.
#[derive(Clone, PartialEq, Eq)]
pub struct AttemptEntry {
    origin: AttemptOrigin,
    name: KeyLocator,
}

impl AttemptEntry {
    /// Who wrote the entry.
    #[must_use]
    pub const fn origin(&self) -> AttemptOrigin {
        self.origin
    }

    /// The name of the item, the locator payload a removal is asked for.
    #[must_use]
    pub const fn name(&self) -> &KeyLocator {
        &self.name
    }
}

/// A list as read, in append order. Made only by [`AttemptList::decode`]; the two
/// writers of this module are the only code that encodes one.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct AttemptList {
    entries: Vec<AttemptEntry>,
}

/// A list file that is not the one canonical encoding (or larger than the cap).
/// Carries nothing of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the attempt list is malformed")]
pub struct MalformedAttemptList;

impl AttemptList {
    /// The list `bytes` encode, by the rules of the module documentation.
    ///
    /// # Errors
    ///
    /// [`MalformedAttemptList`] for any other form, also an empty input (an empty
    /// list is no file).
    pub fn decode(bytes: &[u8]) -> Result<Self, MalformedAttemptList> {
        let Some((&VERSION, rest)) = bytes.split_first() else {
            return Err(MalformedAttemptList);
        };
        let Some((&count, mut rest)) = rest.split_first() else {
            return Err(MalformedAttemptList);
        };
        let count = usize::from(count);
        if !(1..=MAX_ATTEMPTS).contains(&count) {
            return Err(MalformedAttemptList);
        }
        let mut list = Self::default();
        for _ in 0..count {
            let (entry, after) = decode_entry(rest)?;
            list.push(entry)?;
            rest = after;
        }
        if rest.is_empty() {
            Ok(list)
        } else {
            Err(MalformedAttemptList)
        }
    }

    /// The entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[AttemptEntry] {
        &self.entries
    }

    /// Whether an entry holds exactly `name`.
    #[must_use]
    pub fn lists(&self, name: &KeyLocator) -> bool {
        self.entries.iter().any(|entry| entry.name == *name)
    }

    /// Appends `entry`, refusing a second entry of the same name.
    fn push(&mut self, entry: AttemptEntry) -> Result<(), MalformedAttemptList> {
        if self.lists(&entry.name) {
            return Err(MalformedAttemptList);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// The one encoding of a list of 1 to [`MAX_ATTEMPTS`] entries, each name of 1
    /// to 4096 bytes; the writers check both before they call it.
    fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![VERSION, count_byte(self.entries.len())];
        for entry in &self.entries {
            let name = entry.name.bytes();
            bytes.push(entry.origin.byte());
            bytes.extend_from_slice(&length_bytes(name.len()));
            bytes.extend_from_slice(name);
        }
        bytes
    }
}

/// The count byte of a list the writers built (at most [`MAX_ATTEMPTS`]).
fn count_byte(count: usize) -> u8 {
    u8::try_from(count).unwrap_or(u8::MAX)
}

/// The two big-endian length bytes of a name the writers checked (at most 4096).
fn length_bytes(length: usize) -> [u8; 2] {
    u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes()
}

/// One entry at the start of `bytes`, and what follows it.
fn decode_entry(bytes: &[u8]) -> Result<(AttemptEntry, &[u8]), MalformedAttemptList> {
    let (header, rest) = bytes
        .split_first_chunk::<ENTRY_HEADER_LEN>()
        .ok_or(MalformedAttemptList)?;
    let origin = AttemptOrigin::from_byte(header[0]).ok_or(MalformedAttemptList)?;
    let length = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if !is_a_valid_name_length(length) {
        return Err(MalformedAttemptList);
    }
    let (name, rest) = rest.split_at_checked(length).ok_or(MalformedAttemptList)?;
    let entry = AttemptEntry {
        origin,
        name: KeyLocator::new(name.to_vec()),
    };
    Ok((entry, rest))
}

const fn is_a_valid_name_length(length: usize) -> bool {
    length >= 1 && length <= MAX_NAME_LEN
}

/// A prepared name whose durable write into the attempt list of its profile
/// returned (holder SL-HOLD-PS966 H2, holder SL-HOLD-PS967 T1 and T5): the only way
/// into a T1 `FactorSource::create`.
///
/// It owns the exact recorded name and the exclusive borrow of the profile lock the
/// list was written under, so the lock can be neither dropped nor used for anything
/// else while the attempt lives, and the locator and the key file of the set-up are
/// written under that same lock (`pigeon-store` `KeyFiles::create_t1`). It has no
/// `Clone`, `Copy` or `Default` and private fields; its struct literal exists only
/// in [`record_attempt`] (and in the test mint `Self::for_tests`). Not a secret;
/// its `Debug` shows neither the lock nor a path.
pub struct RecordedAttempt<'lock> {
    lock: &'lock mut ProfileLock,
    locator: KeyLocator,
}

impl RecordedAttempt<'_> {
    /// The recorded name, as the adapter prepared it: the locator payload of the
    /// item, which the set-up stores under and the caller writes to locator-10.
    #[must_use]
    pub const fn locator(&self) -> &KeyLocator {
        &self.locator
    }

    /// The lock the attempt holds, reborrowed: it stays held and exclusive.
    /// `pigeon-store` writes the files of the set-up through it (the staging
    /// database, the locator and the key file, holder SL-HOLD-PS967 7/6 item 1);
    /// every other crate is refused the call by its `clippy.toml` (card PS-967).
    pub const fn lock_mut(&mut self) -> &mut ProfileLock {
        &mut *self.lock
    }

    /// An attempt minted by a test, which writes no attempt list. Compiled only
    /// with the `test-support` feature (and in this crate's own tests), so it does
    /// not resolve in a product build (`tools/dev/product-artifact-check.sh`). The
    /// gate sits on the function, not on an impl block, so the `sync` check of that
    /// script reads it as `for_tests`, one of its markers (card PS-976); the
    /// attempt borrows `lock`, the function's own (elided) lifetime, so no product
    /// impl names one.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn for_tests(lock: &mut ProfileLock, locator: KeyLocator) -> RecordedAttempt<'_> {
        RecordedAttempt { lock, locator }
    }
}

/// Shows neither the lock (its path names the profile) nor the name.
impl fmt::Debug for RecordedAttempt<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordedAttempt")
            .finish_non_exhaustive()
    }
}

/// Why [`record_attempt`] recorded nothing. Carries no name and no path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordAttemptError {
    /// The target is not the attempt list; refused before any I/O.
    #[error("the target is not the attempt list")]
    WrongTarget,
    /// The list on disk is not canonical (it is kept byte for byte), or the
    /// prepared name is empty or longer than 4096 bytes.
    #[error("the attempt list is malformed")]
    Malformed,
    /// The list holds [`MAX_ATTEMPTS`] entries; the file is unchanged.
    #[error("the attempt list is full")]
    Full,
    /// The prepared name is already listed; the file is unchanged.
    #[error("the name is already in the attempt list")]
    Duplicate,
    /// The list could not be read or written; the file is unchanged, and no
    /// attempt was minted.
    #[error("the attempt list could not be read or written: {0:?}")]
    Io(io::ErrorKind),
}

impl From<io::Error> for RecordAttemptError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Appends the name of `prepared` to the attempt list `target` names and mints the
/// attempt from that write (see the module documentation). `target` must be the
/// attempt list (`SiblingFile::AttemptList`), checked before any I/O; its lock moves
/// into the attempt. The file is read and decoded here, under that lock.
///
/// # Errors
///
/// [`RecordAttemptError::WrongTarget`] before any I/O; [`RecordAttemptError::Malformed`],
/// [`RecordAttemptError::Full`] or [`RecordAttemptError::Duplicate`] with the file
/// byte-equal; [`RecordAttemptError::Io`] when the read or the atomic write failed
/// (the file is then unchanged). No attempt exists after any error.
pub fn record_attempt(
    target: KeyFileTarget<'_>,
    prepared: PreparedLocator,
) -> Result<RecordedAttempt<'_>, RecordAttemptError> {
    let (lock, path) = target
        .into_attempt_list()
        .ok_or(RecordAttemptError::WrongTarget)?;
    let mut list = read_list(&path)?.unwrap_or_default();
    let locator = prepared.into_locator();
    if !is_a_valid_name_length(locator.bytes().len()) {
        return Err(RecordAttemptError::Malformed);
    }
    if list.lists(&locator) {
        return Err(RecordAttemptError::Duplicate);
    }
    if list.entries.len() >= MAX_ATTEMPTS {
        return Err(RecordAttemptError::Full);
    }
    list.entries.push(AttemptEntry {
        origin: AttemptOrigin::Attempt,
        name: locator.clone(),
    });
    write_atomically_at(&path, &list.encode())?;
    // The one struct literal of a product build: after the write returned, so the
    // name is on the disk before any `CreateItem` can carry it.
    Ok(RecordedAttempt { lock, locator })
}

/// Drops from the attempt list `target` names exactly the entries whose name is in
/// `names`, and removes the file and its temporaries (then syncs the directory)
/// when no entry is left. Reads and decodes the file itself, under the lock. A
/// name that is not listed is ignored; an absent file only has its temporaries
/// swept; a list that loses no entry is not rewritten.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] before any I/O for a target of another file;
/// [`io::ErrorKind::InvalidData`] for a malformed file, kept byte for byte; any
/// failure of the read, the write or the removal, with every entry kept.
pub fn retire_attempts(target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
    let Some((_lock, path)) = target.into_attempt_list() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the target is not the attempt list",
        ));
    };
    let Some(mut list) = read_list(&path).map_err(io_error_of)? else {
        return temporaries::remove_temporaries(&path);
    };
    let before = list.entries.len();
    list.entries.retain(|entry| !names.contains(&entry.name));
    if list.entries.len() == before {
        return Ok(());
    }
    write_after_a_drop(&path, &list)
}

/// Writes `list` at `path` after a drop, for both writers that drop: no entry left removes
/// the temporaries, then the file (an empty list is no file); any other list is written atomically.
fn write_after_a_drop(path: &Path, list: &AttemptList) -> io::Result<()> {
    if list.entries.is_empty() {
        temporaries::remove_temporaries(path)?;
        remove_at(path)
    } else {
        write_atomically_at(path, &list.encode())
    }
}

/// The list at `path`, `None` when there is no file. Read with the cap of
/// [`ATTEMPT_LIST_MAX_LEN`] before any byte is parsed.
fn read_list(path: &Path) -> Result<Option<AttemptList>, RecordAttemptError> {
    match read_bounded(path, ATTEMPT_LIST_MAX_LEN) {
        Ok(bytes) => AttemptList::decode(&bytes)
            .map(Some)
            .map_err(|MalformedAttemptList| RecordAttemptError::Malformed),
        Err(ReadError::NotFound) => Ok(None),
        Err(ReadError::TooLarge) => Err(RecordAttemptError::Malformed),
        Err(ReadError::Io(error)) => Err(error.into()),
    }
}

/// The I/O form of a read failure of [`retire_attempts`].
fn io_error_of(error: RecordAttemptError) -> io::Error {
    match error {
        RecordAttemptError::Io(kind) => kind.into(),
        RecordAttemptError::WrongTarget
        | RecordAttemptError::Malformed
        | RecordAttemptError::Full
        | RecordAttemptError::Duplicate => {
            io::Error::new(io::ErrorKind::InvalidData, "the attempt list is malformed")
        }
    }
}
