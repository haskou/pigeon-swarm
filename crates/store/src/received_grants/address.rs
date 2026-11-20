// SPDX-License-Identifier: AGPL-3.0-only
//! The device address of the sender of a grant: the part of a grant record
//! name that names the sender (ADR 0011 section 2.6, decision S2; the name
//! layout is documented in [`super`]). One address has one text: [`parse`]
//! refuses every other shape, and [`from_parts`] writes the canonical one from
//! two typed 32-byte parts, so the account part and the device part cannot be
//! swapped without a compile error.
//!
//! [`parse`]: SenderDeviceAddress::parse
//! [`from_parts`]: SenderDeviceAddress::from_parts

use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{hex, unhex};

/// The account part of a [`SenderDeviceAddress`]: the 32 bytes of the sender's
/// `AccountId`. A named type only, so that it cannot stand where the device
/// part is expected; it checks nothing (any 32 bytes are an account part).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SenderAccountId(pub [u8; 32]);

/// The device part of a [`SenderDeviceAddress`]: the 32-byte hash of the
/// sender's device key, `SHA-256("pigeon.device-address.v1" || key)`
/// (`DeviceAuthPublicKey::device_address_hash` in `pigeon-crypto`). A named
/// type only, so that it cannot stand where the account part is expected; it
/// checks nothing (any 32 bytes are a device part).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SenderDeviceKeyHash(pub [u8; 32]);

/// The device address of the sender of a grant, in the canonical name form of
/// ADR 0011 section 2.6 (decision S2): the lower-case hex of the 32-byte
/// account id, a dot, and the lower-case hex of the 32-byte device-key hash.
/// Not a secret, but not logged at info level or above (it names an account).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SenderDeviceAddress(String);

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
        // Each part is 64 lower-case hex digits, by one check for both; the
        // first dot splits them, so a second dot is a non-hex digit of the
        // device part.
        let well_formed = text.len() == Self::LEN
            && text.split_once('.').is_some_and(|(account, device)| {
                [account, device]
                    .into_iter()
                    .all(|part| part.len() == 64 && unhex(part).is_some())
            });
        if well_formed {
            Ok(Self(text.to_owned()))
        } else {
            Err(StoreError::Mailbox(MailboxError::SenderAddressInvalid))
        }
    }

    /// The address of an account and a device-key hash, never parsed: it cannot
    /// fail. The account part comes first in the text, as in the name.
    #[must_use]
    pub fn from_parts(account_id: SenderAccountId, device_key_hash: SenderDeviceKeyHash) -> Self {
        Self(format!(
            "{}.{}",
            hex(&account_id.0),
            hex(&device_key_hash.0)
        ))
    }

    /// The canonical name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Like a mailbox id, an address names a party, so `Debug` shows only its first
/// four digits.
impl std::fmt::Debug for SenderDeviceAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "SenderDeviceAddress({}..)",
            self.0.get(..4).unwrap_or("")
        )
    }
}
