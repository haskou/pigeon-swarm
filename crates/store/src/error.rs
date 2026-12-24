// SPDX-License-Identifier: AGPL-3.0-only
//! Typed errors of the store. No variant carries a key, a file content or a
//! path (paths name the profile; the caller knows them).
//!
//! [`StoreError`] holds the errors of the database and the file system itself
//! and wraps one family enum per responsibility (key files, identity, prekeys,
//! contacts, sessions, own records, the profile format, own-device state,
//! mailboxes, batch sequences, the chat history, the outbox, the seen message ids, the message
//! requests); a new variant
//! goes into its family.

use pigeon_crypto::error::{CryptoError, LocalProtectionError};
use thiserror::Error;

mod batch_sequence;
mod contact;
mod history;
mod identity;
mod key_file;
mod mailbox;
mod message_request;
mod outbox;
mod own_device;
mod own_record;
mod prekey;
mod profile_format;
mod seen_message;
mod session;

pub use batch_sequence::BatchSequenceError;
pub use contact::ContactError;
pub use history::HistoryError;
pub use identity::IdentityError;
pub use key_file::KeyFileError;
pub use mailbox::MailboxError;
pub use message_request::MessageRequestError;
pub use outbox::OutboxError;
pub use own_device::OwnDeviceError;
pub use own_record::OwnRecordError;
pub use prekey::PrekeyError;
pub use profile_format::ProfileFormatError;
pub use seen_message::SeenMessageError;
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
    /// The storage did not open with this key (a wrong key, or a container
    /// that is not a database of this profile).
    #[error("the database does not open with this key")]
    KeyRefused,
    /// A page or block of the container failed the backend's own
    /// authentication (a page HMAC of `SQLCipher`); this connection is not used
    /// again.
    #[error("a page of the database failed its authentication")]
    ContainerAuthentication,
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
    /// The backend has no encryption of its own (`SQLCipher`: an empty
    /// `cipher_version`): refusing to write unencrypted data.
    #[error("the database library has no encryption")]
    NoEncryption,
    /// A setting of the fixed policy did not read back as set; carries the
    /// fixed name of the setting only.
    #[error("the database policy `{0}` could not be applied")]
    BackendPolicyNotApplied(&'static str),
    /// The storage of the database is missing (open) or already present
    /// (create).
    #[error("the database file is missing or already present")]
    StorageMissingOrPresent,
    /// Any other failure of the backend; carries the backend's own result code
    /// when it gave one (`SQLite`: the extended result code), and nothing else.
    #[error("backend fault{}", BackendCode(*.0))]
    BackendFault(Option<i32>),
    /// A file-system failure; carries the error kind only.
    #[error("file system error: {0:?}")]
    Io(std::io::ErrorKind),
    /// A generic writer or deleter of the database was given a name in a
    /// namespace that only its own module writes: the sessions table, the chat
    /// history, the outbox, a contact tombstone, the seen message ids or the message requests (a
    /// deleter: every one but the sessions table).
    /// Nothing was written or removed. The error carries neither the name nor
    /// the value (ADR 0011 section 2.6).
    #[error("the record name is reserved for a table of the store")]
    ReservedRecordName,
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
    /// The contact records, the notices about the devices of a contact, the accepted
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
    /// The rows, the counter and the page reads of the local chat history.
    #[error(transparent)]
    History(#[from] HistoryError),
    /// The queued sealed copies, their delivery state and their caps.
    #[error(transparent)]
    Outbox(#[from] OutboxError),
    /// The ids of the messages this device showed, per sender.
    #[error(transparent)]
    SeenMessage(#[from] SeenMessageError),
    /// The head of a message request, and its eviction.
    #[error(transparent)]
    MessageRequest(#[from] MessageRequestError),
}

/// The code of a [`StoreError::BackendFault`] as the end of its text: ` <code>`
/// when there is one, nothing otherwise.
struct BackendCode(Option<i32>);

impl std::fmt::Display for BackendCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(code) => write!(formatter, " {code}"),
            None => Ok(()),
        }
    }
}

mod conversions;

#[cfg(test)]
mod tests;
