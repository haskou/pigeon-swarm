// SPDX-License-Identifier: AGPL-3.0-only
//! The device address of the sender of a grant: the part of a grant record
//! name that names the sender (ADR 0011 section 2.6, decision S2; the name
//! layout is documented in [`super`]). One address has one text: [`parse`]
//! refuses every other shape and hands the parts it read to [`from_parts`],
//! the one writer of the canonical text, which takes two typed 32-byte parts,
//! so the account part and the device part cannot be swapped without a compile
//! error. The parts are read back typed ([`account_part`], [`key_hash_part`]),
//! never by splitting the text.
//!
//! [`parse`]: SenderDeviceAddress::parse
//! [`from_parts`]: SenderDeviceAddress::from_parts
//! [`account_part`]: SenderDeviceAddress::account_part
//! [`key_hash_part`]: SenderDeviceAddress::key_hash_part

use pigeon_crypto::hex;

use crate::error::{MailboxError, StoreError};
use crate::record_hex::unhex;

/// The account part of a [`SenderDeviceAddress`]: the 32 bytes of the sender's
/// `AccountId`. A named type only, so that it cannot stand where the device
/// part is expected; it checks nothing (any 32 bytes are an account part). No
/// `Debug` or `Display`: it names an account.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SenderAccountId(pub [u8; 32]);

/// The device part of a [`SenderDeviceAddress`]: the 32-byte hash of the
/// sender's device key, `SHA-256("pigeon.device-address.v1" || key)`
/// (`DeviceAuthPublicKey::device_address_hash` in `pigeon-crypto`). A named
/// type only, so that it cannot stand where the account part is expected; it
/// checks nothing (any 32 bytes are a device part). No `Debug` or `Display`: it
/// names a device.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SenderDeviceKeyHash(pub [u8; 32]);

/// The device address of the sender of a grant, in the canonical name form of
/// ADR 0011 section 2.6 (decision S2): the lower-case hex of the 32-byte
/// account id, a dot, and the lower-case hex of the 32-byte device-key hash.
/// Not a secret, but not logged at info level or above (it names an account).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SenderDeviceAddress {
    /// The canonical name, written by [`SenderDeviceAddress::from_parts`] only.
    text: String,
    /// The account part the name was written from.
    account_id: SenderAccountId,
    /// The device part the name was written from.
    device_key_hash: SenderDeviceKeyHash,
}

impl SenderDeviceAddress {
    /// Length of the canonical name: 64 digits, a dot, 64 digits.
    pub const LEN: usize = 64 + 1 + 64;

    /// Reads an address from outside, checking its exact shape (one name).
    ///
    /// # Errors
    ///
    /// [`MailboxError::SenderAddressInvalid`] for any other length, an upper-case
    /// or non-hex digit, or a dot in another place.
    pub fn parse(text: &str) -> Result<Self, StoreError> {
        // Each part is 64 lower-case hex digits, by one reader for both; the
        // first dot splits them, so a second dot is a non-hex digit of the
        // device part. Two parts of 32 bytes and the dot are the whole length.
        let parts = text
            .split_once('.')
            .and_then(|(account, device)| Some((part_bytes(account)?, part_bytes(device)?)));
        match parts {
            Some((account_id, device_key_hash)) => Ok(Self::from_parts(
                SenderAccountId(account_id),
                SenderDeviceKeyHash(device_key_hash),
            )),
            None => Err(StoreError::Mailbox(MailboxError::SenderAddressInvalid)),
        }
    }

    /// The address of an account and a device-key hash, never parsed: it cannot
    /// fail. The account part comes first in the text, as in the name.
    #[must_use]
    pub fn from_parts(account_id: SenderAccountId, device_key_hash: SenderDeviceKeyHash) -> Self {
        Self {
            text: format!(
                "{}.{}",
                hex::encode(&account_id.0),
                hex::encode(&device_key_hash.0)
            ),
            account_id,
            device_key_hash,
        }
    }

    /// The canonical name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The account part: the sender's `AccountId`, as the address was built or
    /// parsed from it.
    #[must_use]
    pub const fn account_part(&self) -> SenderAccountId {
        self.account_id
    }

    /// The device part: the hash of the sender's device key, as the address was
    /// built or parsed from it.
    #[must_use]
    pub const fn key_hash_part(&self) -> SenderDeviceKeyHash {
        self.device_key_hash
    }
}

/// The 32 bytes of one part of an address: exactly 64 lower-case hex digits.
fn part_bytes(part: &str) -> Option<[u8; 32]> {
    unhex(part)?.try_into().ok()
}

/// Like a mailbox id, an address names a party, so `Debug` shows only its first
/// four digits.
impl std::fmt::Debug for SenderDeviceAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "SenderDeviceAddress({}..)",
            self.text.get(..4).unwrap_or("")
        )
    }
}
