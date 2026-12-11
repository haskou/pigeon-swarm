// SPDX-License-Identifier: AGPL-3.0-only
//! The public profile records (the `Profile` of spec section 3.1) a profile keeps: its own,
//! exactly as signed, and the newest verified one of each contact (ADR 0011 section 2.6.4).
//!
//! The store keeps bytes and a version and verifies no signature: the caller derives the version
//! from verified bytes and verifies what it reads back. Two kinds of row, each one record:
//! - `own.profile.v1`: the own profile as signed, kept **before** its first request leaves, so a
//!   resend sends the very bytes (both signatures are randomized: another signature over one
//!   version is a fork to every receiver that keeps the first). Format 1 is "not yet accepted by a
//!   node", format 2 "accepted"; the mark only goes from 1 to 2, with the same bytes.
//! - `contact.profile.v1.<account hex>`: the newest verified profile of one contact; its version
//!   is the floor a served profile must pass.
//!
//! Both are compare-and-swap writes that refuse a lower version and other bytes at an equal one.
//! [`load_own`] and [`load_contact`] refuse what the encoder would not write: a length past the
//! stored bytes or over `MAX_SIGNED_RECORD_BYTES`, a trailing byte, an unknown format.

use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::account::AccountId;

use crate::contacts::{SignedRecord, account_hex};
use crate::database::{Database, Transaction};
use crate::error::{ContactError, OwnRecordError, StoreError};

/// The name of the own profile row.
const OWN_NAME: &str = "own.profile.v1";
/// The prefix of a contact profile row; the account id in hex follows.
const CONTACT_PREFIX: &str = "contact.profile.v1.";
/// The format byte of an own profile no node has accepted yet.
const FORMAT_UNSENT: u8 = 1;
/// The format byte of an own profile a node accepted.
const FORMAT_ACCEPTED: u8 = 2;
/// The format byte of a contact profile.
const FORMAT_CONTACT: u8 = 1;

/// The own profile as signed, and whether a node accepted exactly these bytes. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptOwnProfile {
    record: SignedRecord,
    accepted: bool,
}

impl KeptOwnProfile {
    /// A profile just signed: kept, not yet accepted by a node.
    #[must_use]
    pub const fn unsent(record: SignedRecord) -> Self {
        Self {
            record,
            accepted: false,
        }
    }

    /// The same profile after a node accepted its bytes.
    #[must_use]
    pub fn into_accepted(self) -> Self {
        Self {
            accepted: true,
            ..self
        }
    }

    /// The signed bytes and the version the caller verified in them.
    #[must_use]
    pub const fn record(&self) -> &SignedRecord {
        &self.record
    }

    /// Whether a node accepted exactly these bytes.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        self.accepted
    }

    /// Whether replacing `self` by `newer` goes forward: a higher version, the very same bytes
    /// with the mark kept or raised (it never goes back to unsent), or a profile a node accepted
    /// in place of one that no node ever accepted (another device of the account published the
    /// same version first, so these bytes were never in force).
    fn is_followed_by(&self, newer: &Self) -> bool {
        newer.record.version() > self.record.version()
            || (newer.record == self.record && (newer.accepted || !self.accepted))
            || (!self.accepted && newer.accepted && newer.record.version() >= self.record.version())
    }

    fn encode(&self) -> Vec<u8> {
        write(
            if self.accepted {
                FORMAT_ACCEPTED
            } else {
                FORMAT_UNSENT
            },
            &self.record,
        )
    }

    fn decode(stored: &[u8]) -> Result<Self, StoreError> {
        let (format, accepted) = match stored.first() {
            Some(&FORMAT_UNSENT) => (FORMAT_UNSENT, false),
            Some(&FORMAT_ACCEPTED) => (FORMAT_ACCEPTED, true),
            _ => return Err(own_malformed()),
        };
        let record = read(stored, format).ok_or_else(own_malformed)?;
        Ok(Self { record, accepted })
    }
}

/// The layout of both kinds: the format byte, the version, the length and the bytes.
fn write(format: u8, record: &SignedRecord) -> Vec<u8> {
    let mut out = RecordWriter::new(format);
    out.put_u64(record.version());
    // The length is at most `MAX_SIGNED_RECORD_BYTES` (checked by `SignedRecord::new`).
    out.put_u32(u32::try_from(record.bytes().len()).unwrap_or(u32::MAX));
    out.put(record.bytes());
    out.finish()
}

/// The record `stored` holds, or `None` for anything the encoder would not write.
fn read(stored: &[u8], format: u8) -> Option<SignedRecord> {
    let mut reader = RecordReader::open(stored, format).ok()?;
    let version = reader.u64().ok()?;
    let length = usize::try_from(reader.u32().ok()?).ok()?;
    // `take` fails past the stored bytes and `SignedRecord::new` refuses a record over its cap.
    let bytes = reader.take(length).ok()?;
    reader.finish().ok()?;
    SignedRecord::new(version, bytes.to_vec()).ok()
}

const fn own_malformed() -> StoreError {
    StoreError::OwnRecord(OwnRecordError::OwnProfileMalformed)
}

const fn contact_malformed() -> StoreError {
    StoreError::Contact(ContactError::ContactProfileMalformed)
}

/// The own profile as kept, or `None` when it never signed one.
///
/// # Errors
///
/// [`OwnRecordError::OwnProfileMalformed`] for a row that is not exactly what this module writes
/// (nothing is rewritten over it); [`StoreError::BackendFault`].
pub fn load_own(database: &Database) -> Result<Option<KeptOwnProfile>, StoreError> {
    database
        .get(OWN_NAME)?
        .map(|stored| KeptOwnProfile::decode(&stored))
        .transpose()
}

/// Keeps `new` as the own profile if the kept one is still `expected` (`None`: still none), in one
/// statement.
///
/// # Errors
///
/// [`OwnRecordError::OwnProfileNotNewer`] for a version below the one in `expected`, other bytes
/// at an equal version, or the accepted mark taken back;
/// [`OwnRecordError::OwnProfileChanged`] when the kept profile is no longer `expected` (read
/// again and decide again; nothing was written); [`StoreError::BackendFault`].
pub fn replace_own(
    database: &Database,
    expected: Option<&KeptOwnProfile>,
    new: &KeptOwnProfile,
) -> Result<(), StoreError> {
    let written = match expected {
        None => database.put_if_absent(OWN_NAME, &new.encode())?,
        Some(expected) => {
            if !expected.is_followed_by(new) {
                return Err(StoreError::OwnRecord(OwnRecordError::OwnProfileNotNewer));
            }
            database.replace_if(OWN_NAME, &expected.encode(), &new.encode())?
        }
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::OwnRecord(OwnRecordError::OwnProfileChanged))
    }
}

fn contact_name(account_id: &AccountId) -> String {
    format!("{CONTACT_PREFIX}{}", account_hex(account_id))
}

/// The newest verified profile held for `account_id`, or `None` when none is held.
///
/// # Errors
///
/// [`ContactError::ContactProfileMalformed`] for a row that is not exactly what this module
/// writes; [`StoreError::BackendFault`].
pub fn load_contact(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<SignedRecord>, StoreError> {
    database
        .get(&contact_name(account_id))?
        .map(|stored| read(&stored, FORMAT_CONTACT).ok_or_else(contact_malformed))
        .transpose()
}

/// Removes, inside `transaction`, the profile held for the contact `account_id` (name, bio and
/// avatar bytes): nothing of a deleted contact stays. A row that is not canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_contact_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<(), StoreError> {
    transaction.delete(&contact_name(account_id))?;
    Ok(())
}

/// Holds `new` as the profile of `account_id` if the held one is still `expected` (`None`: still
/// none), in one statement. The same record again is not a change.
///
/// # Errors
///
/// [`ContactError::ContactProfileNotNewer`] for a version below the one in `expected` or other
/// bytes at an equal version; [`ContactError::ContactProfileChanged`] when the held profile is no
/// longer `expected` (nothing was written); [`StoreError::BackendFault`].
pub fn replace_contact(
    database: &Database,
    account_id: &AccountId,
    expected: Option<&SignedRecord>,
    new: &SignedRecord,
) -> Result<(), StoreError> {
    let name = contact_name(account_id);
    let encoded = write(FORMAT_CONTACT, new);
    let written = match expected {
        None => database.put_if_absent(&name, &encoded)?,
        Some(expected) => {
            if !expected.is_followed_by(new) {
                return Err(StoreError::Contact(ContactError::ContactProfileNotNewer));
            }
            database.replace_if(&name, &write(FORMAT_CONTACT, expected), &encoded)?
        }
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::Contact(ContactError::ContactProfileChanged))
    }
}
