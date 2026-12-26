// SPDX-License-Identifier: AGPL-3.0-only
//! The two stored value layouts of the own mailboxes and the record names
//! (documented in [`super`]). Decoding checks the format byte, the exact
//! length and the canonical form of every public key before anything is
//! opened, and refuses with one error whatever is wrong.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::local_protection::mailbox_key_wrap::{
    WrappedMailboxKey, WrappedMailboxWriteKey,
};
use pigeon_crypto::mailbox_key::MailboxPublicKey;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{
    FORMAT, PUBLIC_LEN, SEALED_LEN, VERSION_LEN, mailbox_id_hex, network_from_hex, network_hex,
    version_hex,
};

/// The prefix of the name of a mailbox record; the network id in hex follows.
pub(super) const MAILBOX_PREFIX: &str = "mailbox.own.v1.";
/// The prefix of the name of a write key record; the mailbox id in hex, a dot
/// and the registration version in hex follow.
pub(super) const WRITE_KEY_PREFIX: &str = "mailbox.write-key.v1.";
/// Length of a mailbox record: format, `MK_public`, version, sealed `MK`.
const MAILBOX_RECORD_LEN: usize = 1 + PUBLIC_LEN + VERSION_LEN + SEALED_LEN;
/// Length of a write key record: format, `WK_public`, sealed `WK`.
const WRITE_KEY_RECORD_LEN: usize = 1 + PUBLIC_LEN + SEALED_LEN;

/// The name of the mailbox record of `network`.
pub(super) fn mailbox_name(network: &NetworkId) -> String {
    format!("{MAILBOX_PREFIX}{}", network_hex(network))
}

/// The network a mailbox record name stands for, or the malformed error.
pub(super) fn network_of_name(name: &str) -> Result<NetworkId, StoreError> {
    name.strip_prefix(MAILBOX_PREFIX)
        .and_then(network_from_hex)
        .ok_or(StoreError::Mailbox(MailboxError::OwnMailboxMalformed))
}

/// The name of the write key record of `mailbox_id` at `version`.
pub(super) fn write_key_name(mailbox_id: &MailboxId, version: u64) -> String {
    write_key_prefix(mailbox_id) + &version_hex(version)
}

/// The start of the name of every write key record of `mailbox_id`.
pub(super) fn write_key_prefix(mailbox_id: &MailboxId) -> String {
    format!("{WRITE_KEY_PREFIX}{}.", mailbox_id_hex(mailbox_id))
}

/// The value of a mailbox record.
pub(super) struct MailboxRecord {
    pub(super) mailbox_public: MailboxPublicKey,
    pub(super) version: u64,
    pub(super) sealed: WrappedMailboxKey,
}

impl MailboxRecord {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        out.put(&self.mailbox_public.serialize());
        out.put_u64(self.version);
        out.put(&self.sealed.to_bytes());
        out.finish()
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader =
            RecordReader::open_exact(record, FORMAT, MAILBOX_RECORD_LEN).map_err(layout)?;
        let mailbox_public =
            MailboxPublicKey::from_serialized(reader.take(PUBLIC_LEN).map_err(layout)?)
                .map_err(|_| malformed())?;
        let version = reader.u64().map_err(layout)?;
        let sealed = WrappedMailboxKey::from_bytes(reader.take(SEALED_LEN).map_err(layout)?)?;
        reader.finish().map_err(layout)?;
        Ok(Self {
            mailbox_public,
            version,
            sealed,
        })
    }

    /// `record` with its version replaced: the successor of a stored mailbox
    /// record, every other byte (the sealed `MK` included) copied, never
    /// serialized again.
    pub(super) fn with_version(record: &[u8], version: u64) -> Result<Vec<u8>, StoreError> {
        Self::decode(record)?;
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let public = reader.take(PUBLIC_LEN).map_err(layout)?;
        reader.u64().map_err(layout)?;
        let mut next = RecordWriter::new(FORMAT);
        next.put(public);
        next.put_u64(version);
        next.put(reader.rest());
        Ok(next.finish())
    }
}

/// The value of a write key record.
pub(super) struct WriteKeyRecord {
    pub(super) write_public: MailboxWritePublicKey,
    pub(super) sealed: WrappedMailboxWriteKey,
}

impl WriteKeyRecord {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        out.put(&self.write_public.serialize());
        out.put(&self.sealed.to_bytes());
        out.finish()
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader =
            RecordReader::open_exact(record, FORMAT, WRITE_KEY_RECORD_LEN).map_err(layout)?;
        let write_public =
            MailboxWritePublicKey::from_serialized(reader.take(PUBLIC_LEN).map_err(layout)?)
                .map_err(|_| malformed())?;
        let sealed = WrappedMailboxWriteKey::from_bytes(reader.take(SEALED_LEN).map_err(layout)?)?;
        reader.finish().map_err(layout)?;
        Ok(Self {
            write_public,
            sealed,
        })
    }
}

/// The refusal of a stored own-mailbox record (this module's two and the
/// registered versions of `registered`).
pub(super) const fn malformed() -> StoreError {
    StoreError::Mailbox(MailboxError::OwnMailboxMalformed)
}

/// Every layout refusal of the own-mailbox records is the one malformed error.
pub(super) const fn layout(_: LayoutError) -> StoreError {
    malformed()
}
