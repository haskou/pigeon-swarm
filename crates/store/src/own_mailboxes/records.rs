// SPDX-License-Identifier: AGPL-3.0-only
//! The two stored value layouts of the own mailboxes and the record names
//! (documented in [`super`]). Decoding checks the format byte, the exact
//! length and the canonical form of every public key before anything is
//! opened, and refuses with one error whatever is wrong.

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
/// Where the version sits inside a mailbox record: after the format byte and
/// `MK_public`.
const VERSION_OFFSET: usize = 1 + PUBLIC_LEN;
/// Length of a mailbox record: format, `MK_public`, version, sealed `MK`.
const MAILBOX_RECORD_LEN: usize = VERSION_OFFSET + VERSION_LEN + SEALED_LEN;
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
    format!(
        "{WRITE_KEY_PREFIX}{}.{}",
        mailbox_id_hex(mailbox_id),
        version_hex(version)
    )
}

/// The value of a mailbox record.
pub(super) struct MailboxRecord {
    pub(super) mailbox_public: MailboxPublicKey,
    pub(super) version: u64,
    pub(super) sealed: WrappedMailboxKey,
}

impl MailboxRecord {
    pub(super) fn encode(&self) -> [u8; MAILBOX_RECORD_LEN] {
        let mut out = [0_u8; MAILBOX_RECORD_LEN];
        out[0] = FORMAT;
        out[1..VERSION_OFFSET].copy_from_slice(&self.mailbox_public.serialize());
        out[VERSION_OFFSET..VERSION_OFFSET + VERSION_LEN]
            .copy_from_slice(&self.version.to_be_bytes());
        out[VERSION_OFFSET + VERSION_LEN..].copy_from_slice(&self.sealed.to_bytes());
        out
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let record: &[u8; MAILBOX_RECORD_LEN] = record
            .try_into()
            .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?;
        if record[0] != FORMAT {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed));
        }
        let mailbox_public = MailboxPublicKey::from_serialized(&record[1..VERSION_OFFSET])
            .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?;
        let version = u64::from_be_bytes(
            record[VERSION_OFFSET..VERSION_OFFSET + VERSION_LEN]
                .try_into()
                .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?,
        );
        let sealed = WrappedMailboxKey::from_bytes(&record[VERSION_OFFSET + VERSION_LEN..])?;
        Ok(Self {
            mailbox_public,
            version,
            sealed,
        })
    }

    /// `record` with its version replaced: the successor of a stored mailbox
    /// record, every other byte (the sealed `MK` included) unchanged.
    pub(super) fn with_version(record: &[u8], version: u64) -> Result<Vec<u8>, StoreError> {
        Self::decode(record)?;
        let mut next = record.to_vec();
        next[VERSION_OFFSET..VERSION_OFFSET + VERSION_LEN].copy_from_slice(&version.to_be_bytes());
        Ok(next)
    }
}

/// The value of a write key record.
pub(super) struct WriteKeyRecord {
    pub(super) write_public: MailboxWritePublicKey,
    pub(super) sealed: WrappedMailboxWriteKey,
}

impl WriteKeyRecord {
    pub(super) fn encode(&self) -> [u8; WRITE_KEY_RECORD_LEN] {
        let mut out = [0_u8; WRITE_KEY_RECORD_LEN];
        out[0] = FORMAT;
        out[1..=PUBLIC_LEN].copy_from_slice(&self.write_public.serialize());
        out[1 + PUBLIC_LEN..].copy_from_slice(&self.sealed.to_bytes());
        out
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let record: &[u8; WRITE_KEY_RECORD_LEN] = record
            .try_into()
            .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?;
        if record[0] != FORMAT {
            return Err(StoreError::Mailbox(MailboxError::OwnMailboxMalformed));
        }
        let write_public = MailboxWritePublicKey::from_serialized(&record[1..=PUBLIC_LEN])
            .map_err(|_| StoreError::Mailbox(MailboxError::OwnMailboxMalformed))?;
        let sealed = WrappedMailboxWriteKey::from_bytes(&record[1 + PUBLIC_LEN..])?;
        Ok(Self {
            write_public,
            sealed,
        })
    }
}
