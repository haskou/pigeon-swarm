// SPDX-License-Identifier: AGPL-3.0-only
//! The pieces that the own-mailbox and received-grant records share (PS-500):
//! lower-case hex for the record names, and the layout constants and the
//! open-error mapping of the stored values.
//!
//! One value has one name. Hex is written lower case only and read back
//! strictly: upper case, odd lengths and non-hex digits are refused, so a
//! record cannot hide under a second spelling of its name.

use std::fmt::Write as _;

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::mailbox_key_wrap::{
    WrappedMailboxKey, WrappedMailboxWriteKey, received::WrappedReceivedWriteKey,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

use crate::error::{MailboxError, StoreError};

/// The only format byte the own-mailbox records write and read. A received
/// grant has its own (`received_grants::records`, card PS-864).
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

/// Lower-case hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The bytes of lower-case hex `text`, or `None` for anything else.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?))
        .collect()
}

/// The value of one lower-case hex digit.
const fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// The hex of a network id, for a record name.
pub(crate) fn network_hex(network: &NetworkId) -> String {
    hex(network.as_bytes())
}

/// The network id named by `text`: canonical hex of 1 to 255 bytes.
pub(crate) fn network_from_hex(text: &str) -> Option<NetworkId> {
    NetworkId::new(unhex(text)?).ok()
}

/// The hex of a mailbox id, for a record name.
pub(crate) fn mailbox_id_hex(mailbox_id: &MailboxId) -> String {
    hex(mailbox_id.as_bytes())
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
    fn hex_round_trips_and_is_lower_case() {
        assert_eq!(hex(&[0x00, 0xab, 0xFF]), "00abff");
        assert_eq!(unhex("00abff"), Some(vec![0x00, 0xab, 0xff]));
    }

    #[test]
    fn upper_case_odd_length_and_non_hex_are_refused() {
        assert_eq!(unhex("00ABff"), None);
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("+1"), None);
    }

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
