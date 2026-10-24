// SPDX-License-Identifier: AGPL-3.0-only
//! The contact card: the public data a device hands out so that others can
//! write to it.
//!
//! It holds the address of the node that keeps the device's mailbox, the
//! mailbox id and the device's prekey bundle. Nothing in it is secret. How a
//! card reaches the sender (a file, a QR code, a directory) is not decided
//! here; in the skeleton it travels out of band, and that channel is what
//! makes the card trustworthy: the sender takes the account from the card.
//!
//! Layout: version byte, 32-byte mailbox id, 2-byte node address length (big
//! endian), the node address (UTF-8), the prekey bundle (rest of the card).

use pigeon_crypto::{account::AccountId, error::CryptoError, prekeys::PublicBundle};
use pigeon_proto::mailbox::{MAILBOX_ID_BYTES, MailboxId};

/// Version of the card layout; the first byte.
const CARD_VERSION: u8 = 1;

/// Longest node address accepted. A multiaddr with a DNS name and a peer id is
/// well under this; the bound only keeps a hostile card small.
pub const MAX_NODE_ADDRESS_BYTES: usize = 512;

/// Largest card accepted: a prekey bundle is 1778 bytes, or 1815 bytes with a
/// one-time prekey (`bundle_wire` v2 in `pigeon-crypto`), so 8 KiB leaves room
/// for the address and for a larger bundle later.
pub const MAX_CARD_BYTES: usize = 8 * 1024;

/// Bytes before the node address: version, mailbox id, address length.
const FIXED_HEADER_BYTES: usize = 1 + MAILBOX_ID_BYTES + 2;

/// Why a card could not be built or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ContactError {
    /// Larger than [`MAX_CARD_BYTES`].
    #[error("the contact card is too large")]
    TooLarge,
    /// Shorter than its own header says.
    #[error("the contact card is truncated")]
    Truncated,
    /// The version byte is unknown.
    #[error("the contact card has an unknown version")]
    UnknownVersion,
    /// The node address is empty, too long or not UTF-8.
    #[error("the contact card has an invalid node address")]
    InvalidNodeAddress,
    /// The prekey bundle does not parse.
    #[error("the contact card has an invalid prekey bundle: {0}")]
    InvalidBundle(CryptoError),
}

/// A device's public card.
#[derive(Clone)]
pub struct ContactCard {
    node_address: String,
    mailbox_id: MailboxId,
    bundle: PublicBundle,
}

impl ContactCard {
    /// Builds a card.
    ///
    /// # Errors
    /// [`ContactError::InvalidNodeAddress`] for an empty or over-long address.
    pub fn new(
        node_address: String,
        mailbox_id: MailboxId,
        bundle: PublicBundle,
    ) -> Result<Self, ContactError> {
        if node_address.is_empty() || node_address.len() > MAX_NODE_ADDRESS_BYTES {
            return Err(ContactError::InvalidNodeAddress);
        }
        Ok(Self {
            node_address,
            mailbox_id,
            bundle,
        })
    }

    /// The node that keeps the mailbox, as an address the transport can dial.
    #[must_use]
    pub fn node_address(&self) -> &str {
        &self.node_address
    }

    /// The mailbox senders write to.
    #[must_use]
    pub const fn mailbox_id(&self) -> &MailboxId {
        &self.mailbox_id
    }

    /// The prekey bundle senders start a session from.
    #[must_use]
    pub const fn bundle(&self) -> &PublicBundle {
        &self.bundle
    }

    /// The account the card belongs to, derived from the bundle's identity key.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::of(self.bundle.identity_key())
    }

    /// The bytes to hand out.
    ///
    /// # Errors
    /// [`ContactError::InvalidBundle`] if the bundle cannot be serialized.
    pub fn encode(&self) -> Result<Vec<u8>, ContactError> {
        let bundle = self
            .bundle
            .to_bytes()
            .map_err(ContactError::InvalidBundle)?;
        let address = self.node_address.as_bytes();
        let address_length =
            u16::try_from(address.len()).map_err(|_| ContactError::InvalidNodeAddress)?;
        let mut bytes = Vec::with_capacity(FIXED_HEADER_BYTES + address.len() + bundle.len());
        bytes.push(CARD_VERSION);
        bytes.extend_from_slice(self.mailbox_id.as_bytes());
        bytes.extend_from_slice(&address_length.to_be_bytes());
        bytes.extend_from_slice(address);
        bytes.extend_from_slice(&bundle);
        if bytes.len() > MAX_CARD_BYTES {
            return Err(ContactError::TooLarge);
        }
        Ok(bytes)
    }

    /// Reads a card received from outside, checking every field.
    ///
    /// # Errors
    /// A [`ContactError`] naming the first field that is invalid.
    pub fn decode(bytes: &[u8]) -> Result<Self, ContactError> {
        if bytes.len() > MAX_CARD_BYTES {
            return Err(ContactError::TooLarge);
        }
        let (header, rest) = bytes
            .split_at_checked(FIXED_HEADER_BYTES)
            .ok_or(ContactError::Truncated)?;
        if header[0] != CARD_VERSION {
            return Err(ContactError::UnknownVersion);
        }
        let mailbox_id = MailboxId::from_slice(&header[1..=MAILBOX_ID_BYTES])
            .map_err(|_| ContactError::Truncated)?;
        let address_length = usize::from(u16::from_be_bytes([
            header[FIXED_HEADER_BYTES - 2],
            header[FIXED_HEADER_BYTES - 1],
        ]));
        if address_length > MAX_NODE_ADDRESS_BYTES {
            return Err(ContactError::InvalidNodeAddress);
        }
        let (address, bundle) = rest
            .split_at_checked(address_length)
            .ok_or(ContactError::Truncated)?;
        let node_address =
            String::from_utf8(address.to_vec()).map_err(|_| ContactError::InvalidNodeAddress)?;
        let bundle = PublicBundle::from_bytes(bundle).map_err(ContactError::InvalidBundle)?;
        Self::new(node_address, mailbox_id, bundle)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use pigeon_crypto::{
        clock::Clock, device::DeviceId, prekeys::generate_prekeys_with_registration_id,
        registration_id::RegistrationId, seed::Seed,
    };

    use super::*;

    struct TestClock;

    impl Clock for TestClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }
    }

    fn card() -> ContactCard {
        let identity = Seed::from_provisioning(
            b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
        )
        .unwrap()
        .identity()
        .unwrap();
        let (bundle, _private) = generate_prekeys_with_registration_id(
            &identity,
            DeviceId::new(1).unwrap(),
            RegistrationId::generate(),
            &TestClock,
        )
        .unwrap();
        ContactCard::new(
            "/ip4/10.0.0.2/tcp/4001/p2p/12D3KooWExample".to_owned(),
            MailboxId::new([5; MAILBOX_ID_BYTES]),
            bundle,
        )
        .unwrap()
    }

    #[test]
    fn a_card_survives_encoding() {
        let original = card();
        let decoded = ContactCard::decode(&original.encode().unwrap()).unwrap();
        assert_eq!(decoded.node_address(), original.node_address());
        assert_eq!(decoded.mailbox_id(), original.mailbox_id());
        assert_eq!(decoded.account_id(), original.account_id());
        assert_eq!(
            decoded.bundle().to_bytes().unwrap(),
            original.bundle().to_bytes().unwrap()
        );
    }

    #[test]
    fn every_truncation_is_refused() {
        let bytes = card().encode().unwrap();
        for length in 0..bytes.len() {
            assert!(ContactCard::decode(&bytes[..length]).is_err(), "{length}");
        }
    }

    #[test]
    fn an_unknown_version_is_refused() {
        let mut bytes = card().encode().unwrap();
        bytes[0] = 9;
        assert_eq!(
            ContactCard::decode(&bytes).err(),
            Some(ContactError::UnknownVersion)
        );
    }

    #[test]
    fn an_address_that_is_not_utf8_is_refused() {
        let mut bytes = card().encode().unwrap();
        bytes[FIXED_HEADER_BYTES] = 0xFF;
        assert_eq!(
            ContactCard::decode(&bytes).err(),
            Some(ContactError::InvalidNodeAddress)
        );
    }

    #[test]
    fn an_address_length_past_the_limit_is_refused() {
        let mut bytes = card().encode().unwrap();
        bytes[FIXED_HEADER_BYTES - 2..FIXED_HEADER_BYTES].copy_from_slice(
            &u16::try_from(MAX_NODE_ADDRESS_BYTES + 1)
                .unwrap()
                .to_be_bytes(),
        );
        assert_eq!(
            ContactCard::decode(&bytes).err(),
            Some(ContactError::InvalidNodeAddress)
        );
    }

    #[test]
    fn a_card_past_the_size_limit_is_refused_before_parsing() {
        let bytes = vec![0_u8; MAX_CARD_BYTES + 1];
        assert_eq!(
            ContactCard::decode(&bytes).err(),
            Some(ContactError::TooLarge)
        );
    }

    #[test]
    fn a_corrupt_bundle_is_refused() {
        let mut bytes = card().encode().unwrap();
        let last = bytes.len() - 1;
        bytes.truncate(last);
        assert!(matches!(
            ContactCard::decode(&bytes),
            Err(ContactError::InvalidBundle(_))
        ));
    }

    #[test]
    fn an_empty_address_is_refused() {
        let bundle = card().bundle().clone();
        assert_eq!(
            ContactCard::new(String::new(), MailboxId::new([1; 32]), bundle).err(),
            Some(ContactError::InvalidNodeAddress)
        );
    }
}
