// SPDX-License-Identifier: AGPL-3.0-only
//! Typed errors of the store. No variant carries a key, a file content or a
//! path (paths name the profile; the caller knows them).
//!
//! [`StoreError`] holds the errors of the database and the file system itself
//! and wraps one family enum per responsibility (key files, identity, prekeys,
//! contacts, sessions, own records, the profile format, own-device state,
//! mailboxes, batch sequences). A new variant goes into the family it belongs to, so no file
//! of this module grows past the size cap.

use pigeon_crypto::error::{CryptoError, LocalProtectionError};
use thiserror::Error;

mod batch_sequence;
mod contact;
mod identity;
mod key_file;
mod mailbox;
mod own_device;
mod own_record;
mod prekey;
mod profile_format;
mod session;

pub use batch_sequence::BatchSequenceError;
pub use contact::ContactError;
pub use identity::IdentityError;
pub use key_file::KeyFileError;
pub use mailbox::MailboxError;
pub use own_device::OwnDeviceError;
pub use own_record::OwnRecordError;
pub use prekey::PrekeyError;
pub use profile_format::ProfileFormatError;
pub use session::SessionError;

/// Everything the store can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    /// A wrap or key failed in the crypto facade.
    #[error(transparent)]
    Protection(#[from] LocalProtectionError),
    /// A device key could not be made in the crypto facade.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The database file did not open with this key (wrong key or not a
    /// `SQLCipher` database of this profile).
    #[error("the database does not open with this key")]
    WrongDatabaseKey,
    /// A page of the database failed its `SQLCipher` authentication; this
    /// connection is not used again.
    #[error("a page of the database failed its authentication")]
    PageAuthentication,
    /// A row of the database does not match its record tag (ADR 0002 section
    /// 2.12): its value, sequence number or name is not the one the store
    /// wrote together, for example an old leaf page joined to the overflow tail
    /// of another record. Nothing of the row was returned or changed.
    #[error("a record of the database failed its authentication")]
    RecordAuthentication,
    /// The pages of the database fail `PRAGMA quick_check`, its rows do not
    /// sum to its head row or are not in strictly increasing name order, or
    /// the file lacks a table or its head (ADR 0002 section 2.12): some pages
    /// come from an older copy of the file. The open is refused.
    #[error("the record set of the database failed its authentication")]
    RecordSetAuthentication,
    /// The library is not `SQLCipher` (empty `cipher_version`): refusing to
    /// write unencrypted data.
    #[error("the database library has no encryption")]
    NotSqlcipher,
    /// A pragma of the fixed policy did not read back as set.
    #[error("the database policy `{0}` could not be applied")]
    PolicyNotApplied(&'static str),
    /// The database file is missing (open) or already present (create).
    #[error("the database file is missing or already present")]
    DatabaseFile,
    /// Any other `SQLite` failure; carries the extended result code only.
    #[error("database error {0}")]
    Sqlite(i32),
    /// A database call failed without an `SQLite` result code (a type
    /// conversion or a misuse of the driver).
    #[error("database driver error")]
    SqliteDriver,
    /// A file-system failure; carries the error kind only.
    #[error("file system error: {0:?}")]
    Io(std::io::ErrorKind),
    /// The format record of the profile database.
    #[error(transparent)]
    ProfileFormat(#[from] ProfileFormatError),
    /// The key files of a profile (`<db>.rootkey`, locators, the T1 attempt list)
    /// and the profile lock.
    #[error(transparent)]
    KeyFile(#[from] KeyFileError),
    /// The device state and the account binding of a profile.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// The used prekey ids, the private prekeys and the held one-time prekeys.
    #[error(transparent)]
    Prekey(#[from] PrekeyError),
    /// The contact records, the notices of removed contact devices, the accepted
    /// correspondents and the contact trust.
    #[error(transparent)]
    Contact(#[from] ContactError),
    /// The sessions table, the session records and the seen base keys.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// The own published records and the device keys this device offered.
    #[error(transparent)]
    OwnRecord(#[from] OwnRecordError),
    /// The observed set of the own account, the own-device notices and the rotation mark.
    #[error(transparent)]
    OwnDevice(#[from] OwnDeviceError),
    /// The own mailbox records, their sealed keys and the received write grants.
    #[error(transparent)]
    Mailbox(#[from] MailboxError),
    /// The batch sequence sent to a node peer.
    #[error(transparent)]
    BatchSequence(#[from] BatchSequenceError),
}

mod conversions;

#[cfg(test)]
mod tests;
