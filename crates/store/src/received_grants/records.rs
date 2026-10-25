// SPDX-License-Identifier: AGPL-3.0-only
//! The stored layout of a received grant and the record names (documented in
//! [`super`]). Decoding checks the format byte, the exact length and the
//! canonical form of the write public key before anything is opened.

use pigeon_crypto::local_protection::mailbox_key_wrap::WrappedMailboxWriteKey;
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox::{MAILBOX_ID_BYTES, MailboxId};

use super::SenderDeviceAddress;
use crate::error::StoreError;
use crate::mailbox_names::{
    FORMAT, PUBLIC_LEN, SEALED_LEN, VERSION_LEN, network_from_hex, network_hex,
};

/// The prefix of a grant record name; the sender address, a dot and the
/// network id in hex follow.
pub(super) const GRANT_PREFIX: &str = "grant.v1.";
/// Where the version starts: after the format byte and the mailbox id.
const VERSION_OFFSET: usize = 1 + MAILBOX_ID_BYTES;
/// Where the public half starts.
const PUBLIC_OFFSET: usize = VERSION_OFFSET + VERSION_LEN;
/// Length of a grant record: format, mailbox id, version, `WK_public`, sealed `WK`.
const GRANT_RECORD_LEN: usize = PUBLIC_OFFSET + PUBLIC_LEN + SEALED_LEN;

/// The name of the record of the grant from `sender` for `network`.
pub(super) fn grant_name(sender: &SenderDeviceAddress, network: &NetworkId) -> String {
    format!("{GRANT_PREFIX}{}.{}", sender.as_str(), network_hex(network))
}

/// The sender and network a grant record name stands for.
pub(super) fn name_parts(name: &str) -> Result<(SenderDeviceAddress, NetworkId), StoreError> {
    let rest = name
        .strip_prefix(GRANT_PREFIX)
        .ok_or(StoreError::ReceivedGrantMalformed)?;
    let (address, network) = rest
        .get(..SenderDeviceAddress::LEN)
        .zip(rest.get(SenderDeviceAddress::LEN..))
        .ok_or(StoreError::ReceivedGrantMalformed)?;
    let network = network
        .strip_prefix('.')
        .and_then(network_from_hex)
        .ok_or(StoreError::ReceivedGrantMalformed)?;
    let sender =
        SenderDeviceAddress::parse(address).map_err(|_| StoreError::ReceivedGrantMalformed)?;
    Ok((sender, network))
}

/// The value of a grant record.
pub(super) struct GrantRecord {
    pub(super) mailbox_id: MailboxId,
    pub(super) version: u64,
    pub(super) write_public: MailboxWritePublicKey,
    pub(super) sealed: WrappedMailboxWriteKey,
}

impl GrantRecord {
    pub(super) fn encode(&self) -> [u8; GRANT_RECORD_LEN] {
        let mut out = [0_u8; GRANT_RECORD_LEN];
        out[0] = FORMAT;
        out[1..VERSION_OFFSET].copy_from_slice(self.mailbox_id.as_bytes());
        out[VERSION_OFFSET..PUBLIC_OFFSET].copy_from_slice(&self.version.to_be_bytes());
        out[PUBLIC_OFFSET..PUBLIC_OFFSET + PUBLIC_LEN]
            .copy_from_slice(&self.write_public.serialize());
        out[PUBLIC_OFFSET + PUBLIC_LEN..].copy_from_slice(&self.sealed.to_bytes());
        out
    }

    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let record: &[u8; GRANT_RECORD_LEN] = record
            .try_into()
            .map_err(|_| StoreError::ReceivedGrantMalformed)?;
        if record[0] != FORMAT {
            return Err(StoreError::ReceivedGrantMalformed);
        }
        let mailbox_id = MailboxId::from_slice(&record[1..VERSION_OFFSET])
            .map_err(|_| StoreError::ReceivedGrantMalformed)?;
        let version = u64::from_be_bytes(
            record[VERSION_OFFSET..PUBLIC_OFFSET]
                .try_into()
                .map_err(|_| StoreError::ReceivedGrantMalformed)?,
        );
        let write_public = MailboxWritePublicKey::from_serialized(
            &record[PUBLIC_OFFSET..PUBLIC_OFFSET + PUBLIC_LEN],
        )
        .map_err(|_| StoreError::ReceivedGrantMalformed)?;
        let sealed = WrappedMailboxWriteKey::from_bytes(&record[PUBLIC_OFFSET + PUBLIC_LEN..])?;
        Ok(Self {
            mailbox_id,
            version,
            write_public,
            sealed,
        })
    }
}
