// SPDX-License-Identifier: AGPL-3.0-only
//! What the own-mailbox and received-grant records share: their layout
//! constants, the open-error mapping, and the names of a network, a mailbox
//! and a registration version in a record name (lower-case hex: written by `pigeon_crypto::hex`, read by `record_hex`).

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::hex;
use pigeon_crypto::local_protection::mailbox_key_wrap::{
    WrappedMailboxKey, WrappedMailboxWriteKey, received::WrappedReceivedWriteKey,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

use crate::error::{MailboxError, StoreError};
use crate::record_hex::unhex;

/// The only format byte the own-mailbox records write and read. A received
/// grant has its own (`received_grants::records`).
pub(crate) const FORMAT: u8 = 1;
/// Length of a public key in a record.
pub(crate) const PUBLIC_LEN: usize = 33;
/// Length of a sealed key (`WrappedMailboxKey::LEN`, same for both write keys).
pub(crate) const SEALED_LEN: usize = 61;
/// Length of a stored registration version.
pub(crate) const VERSION_LEN: usize = 8;

const _: () = assert!(SEALED_LEN == WrappedMailboxKey::LEN);
const _: () = assert!(SEALED_LEN == WrappedMailboxWriteKey::LEN);
const _: () = assert!(SEALED_LEN == WrappedReceivedWriteKey::LEN);

/// A sealed key whose tag does not verify is damage, not a wrong password (the
/// database already opened under this root key).
pub(crate) fn open_error(error: LocalProtectionError) -> StoreError {
    match error {
        LocalProtectionError::WrongPasswordOrFactor => {
            StoreError::Mailbox(MailboxError::MailboxKeyDoesNotOpen)
        }
        other => other.into(),
    }
}

/// The hex of a network id, for a record name.
pub(crate) fn network_hex(network: &NetworkId) -> String {
    hex::encode(network.as_bytes())
}

/// The network id named by `text`: canonical hex of 1 to 255 bytes.
pub(crate) fn network_from_hex(text: &str) -> Option<NetworkId> {
    NetworkId::new(unhex(text)?).ok()
}

/// The hex of a mailbox id, for a record name.
pub(crate) fn mailbox_id_hex(mailbox_id: &MailboxId) -> String {
    hex::encode(mailbox_id.as_bytes())
}

/// A registration version as 16 hex digits: the 8 bytes of a `u64`, zero
/// padded, so the names of one mailbox sort by version.
pub(crate) fn version_hex(version: u64) -> String {
    format!("{version:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_name_needs_one_to_255_bytes() {
        assert!(network_from_hex("").is_none());
        assert!(network_from_hex(&"ab".repeat(255)).is_some());
        assert!(network_from_hex(&"ab".repeat(256)).is_none());
    }

    #[test]
    fn a_version_is_sixteen_digits_that_sort_by_value() {
        assert_eq!(version_hex(1), "0000000000000001");
        assert!(version_hex(9) < version_hex(10));
        assert_eq!(version_hex(u64::MAX), "ffffffffffffffff");
    }
}
