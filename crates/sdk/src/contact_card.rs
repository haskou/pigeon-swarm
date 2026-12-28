// SPDX-License-Identifier: AGPL-3.0-only
//! The contact card, version 2: who to write to and where to reach them (ADR 0021 section 2.12.1, spec
//! section 4.5). It names no mailbox, because a sender writes to a mailbox only with a grant, and a
//! first message goes through the intro queue of the device.
//!
//! Layout, all lengths fixed or bounded before anything is read from them: `0x02 | account id (32)
//! | count (1, 1..=4) | count x (length (u16 BE, 1..=255) | multiaddr)`. Each multiaddr is in
//! binary form, re-encodes to the same bytes and ends in `/p2p/<peer id>` (the check of
//! [`crate::linking_code`]), so one card has one encoding; a peer id appears once and nothing
//! follows the last address. The addresses are the nodes where the device publishes its bundle and
//! holds its intro queue; the first also holds the registered mailbox.
//!
//! The account id is a claim: the sender resolves the account through the directory of a card node
//! and proves that the `IdentityDoc` it is served hashes to the claim before it trusts anything
//! (`resolve_claimed_account`). Nothing here echoes the input in an error.
//!
//! The text form (`PIGEON://CARD/` and Crockford base32) is [`ContactCard::to_text`] and
//! [`ContactCard::from_text`] (ADR 0021 section 2.12.1).

use libp2p_identity::PeerId;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};

mod text;

pub use text::{CARD_TEXT_PREFIX, MAX_CARD_TEXT_BYTES, MAX_CARD_TEXT_INPUT_BYTES};

use crate::{
    error::SdkError,
    linking_code::{CheckCode, MAX_ADDRESS_BYTES, MIN_ADDRESS_BYTES, canonical_address},
};

/// The version byte of this layout.
const CARD_VERSION: u8 = 2;

/// The most node addresses one card names.
pub const MAX_CARD_NODES: usize = 4;

/// The bytes of one address length field.
const LENGTH_FIELD_BYTES: usize = 2;

/// The bytes before the addresses: version, account id, count.
const FIXED_BYTES: usize = 1 + ACCOUNT_ID_LEN + 1;

/// The largest card: the fixed part and [`MAX_CARD_NODES`] addresses of the
/// longest size, each with its length field (ADR 0021 section 2.12.1). Derived from
/// the bounds, so it cannot drift from them.
pub const MAX_CARD_BYTES: usize =
    FIXED_BYTES + MAX_CARD_NODES * (LENGTH_FIELD_BYTES + MAX_ADDRESS_BYTES);

/// Why a card could not be built or read. Every variant is a fixed text with no
/// byte of the input in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ContactCardError {
    /// Larger than [`MAX_CARD_BYTES`]; refused before the version is read.
    #[error("the contact card is too large")]
    TooLarge,
    /// Shorter than its own header says.
    #[error("the contact card is truncated")]
    Truncated,
    /// The version byte is not 2 (a card of version 1 is refused too).
    #[error("the contact card has an unknown version")]
    UnknownVersion,
    /// The count of node addresses is not 1 to 4.
    #[error("the contact card names no node or too many")]
    InvalidCount,
    /// An address length is not 1 to 255.
    #[error("the contact card has a node address of an invalid length")]
    InvalidAddressLength,
    /// An address is not canonical or does not end in `/p2p/<peer id>`.
    #[error("the contact card has an invalid node address")]
    InvalidAddress,
    /// Two addresses name the same peer id.
    #[error("the contact card names one node twice")]
    DuplicateNode,
    /// A byte follows the last address.
    #[error("the contact card has bytes after its last address")]
    TrailingBytes,
    /// The text does not start with the card prefix, `PIGEON://CARD/`.
    #[error("the text is not a contact card text")]
    WrongPrefix,
    /// The text has a character that is not an upper-case symbol of the alphabet.
    #[error("the contact card text has an invalid symbol")]
    InvalidSymbol,
    /// The symbols are not the canonical encoding of any byte string.
    #[error("the contact card text is not canonical")]
    InvalidEncoding,
}

/// One node of a card: its address in the form the transport dials, and the peer
/// id the address ends in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CardNode {
    text: String,
    binary: Vec<u8>,
    peer_id: PeerId,
}

impl CardNode {
    /// The node at the multiaddr `binary`, which must be canonical and end in `/p2p/<peer id>`.
    fn at_binary_address(binary: &[u8]) -> Result<Self, ContactCardError> {
        let (address, peer_id) =
            canonical_address(binary).ok_or(ContactCardError::InvalidAddress)?;
        Ok(Self {
            text: address.to_string(),
            binary: binary.to_vec(),
            peer_id,
        })
    }
}

/// A device's public card. Public data; no secret in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactCard {
    account_id: [u8; ACCOUNT_ID_LEN],
    nodes: Vec<CardNode>,
}

impl ContactCard {
    /// A card for `account_id` at `node_addresses`, each a multiaddr in text
    /// form ending in `/p2p/<peer id>`.
    ///
    /// # Errors
    /// [`ContactCardError::InvalidCount`] for no address or more than four;
    /// [`ContactCardError::InvalidAddress`] for an address that is not
    /// canonical, has no `/p2p` tail or is too long;
    /// [`ContactCardError::DuplicateNode`] for one peer id twice.
    pub(crate) fn new_crypto(
        account_id: &AccountId,
        node_addresses: &[String],
    ) -> Result<Self, ContactCardError> {
        let mut nodes = Vec::with_capacity(node_addresses.len());
        for text in node_addresses {
            let (address, peer_id) = crate::linking_code::check_node_address(text)
                .map_err(|_| ContactCardError::InvalidAddress)?;
            nodes.push(CardNode {
                text: address.to_string(),
                binary: address.to_vec(),
                peer_id,
            });
        }
        Self::checked(*account_id.as_bytes(), nodes)
    }

    /// A card for `account_id` at `node_addresses`, each a multiaddr in text
    /// form ending in `/p2p/<peer id>`.
    ///
    /// # Errors
    /// [`ContactCardError::InvalidCount`] for no address or more than four;
    /// [`ContactCardError::InvalidAddress`] for an address that is not
    /// canonical, has no `/p2p` tail or is too long;
    /// [`ContactCardError::DuplicateNode`] for one peer id twice.
    pub fn new(
        account_id: &crate::identifiers::AccountId,
        node_addresses: &[String],
    ) -> Result<Self, ContactCardError> {
        Self::new_crypto(account_id.as_crypto(), node_addresses)
    }

    /// A card for `account_id` at the multiaddrs `addresses` in binary form, as
    /// [`ContactCard::node_bytes`] gives them.
    ///
    /// # Errors
    /// The errors of [`ContactCard::new_crypto`].
    pub(crate) fn at_binary_addresses<'a>(
        account_id: &AccountId,
        addresses: impl Iterator<Item = &'a [u8]>,
    ) -> Result<Self, ContactCardError> {
        let nodes = addresses
            .map(CardNode::at_binary_address)
            .collect::<Result<_, _>>()?;
        Self::checked(*account_id.as_bytes(), nodes)
    }

    /// The card without the nodes at the addresses `left_out` accepts, or `None` when no node is
    /// left.
    pub(crate) fn without_nodes(self, left_out: impl Fn(&str) -> bool) -> Option<Self> {
        let mut card = self;
        card.nodes.retain(|node| !left_out(&node.text));
        (!card.nodes.is_empty()).then_some(card)
    }

    /// The count and duplicate rules, shared by the writer and the reader.
    fn checked(
        account_id: [u8; ACCOUNT_ID_LEN],
        nodes: Vec<CardNode>,
    ) -> Result<Self, ContactCardError> {
        if nodes.is_empty() || nodes.len() > MAX_CARD_NODES {
            return Err(ContactCardError::InvalidCount);
        }
        for (index, node) in nodes.iter().enumerate() {
            if nodes[..index]
                .iter()
                .any(|earlier| earlier.peer_id == node.peer_id)
            {
                return Err(ContactCardError::DuplicateNode);
            }
        }
        Ok(Self { account_id, nodes })
    }

    /// The account the card claims, as bytes: a claim until the directory proves
    /// it (see the module documentation).
    #[must_use]
    pub const fn account_bytes(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account_id
    }

    /// The account number of the account the card names. It is a claim, as
    /// [`ContactCard::account_bytes`] is: it says which account the card is of, and is no
    /// proof of who the person is.
    #[must_use]
    pub fn account_number(&self) -> CheckCode {
        CheckCode::of_hash_bytes(&self.account_id)
    }

    /// The node addresses, in card order, as the transport dials them.
    pub fn node_addresses(&self) -> impl Iterator<Item = &str> {
        self.nodes.iter().map(|node| node.text.as_str())
    }

    /// The node addresses, in card order, as multiaddrs in binary form.
    pub(crate) fn node_bytes(&self) -> impl Iterator<Item = &[u8]> {
        self.nodes.iter().map(|node| node.binary.as_slice())
    }

    /// The bytes to hand out.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_CARD_BYTES);
        bytes.push(CARD_VERSION);
        bytes.extend_from_slice(&self.account_id);
        // The count is at most four and an address at most 255 bytes: both were
        // checked when the card was made or read, so these conversions hold.
        bytes.push(u8::try_from(self.nodes.len()).unwrap_or(u8::MAX));
        for node in &self.nodes {
            let length = u16::try_from(node.binary.len()).unwrap_or(u16::MAX);
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(&node.binary);
        }
        bytes
    }

    /// Reads a card received from outside. The order of the checks is the rule:
    /// the size cap first, then the version, the count, each address length
    /// before the address is sliced, the canonical form, the duplicates and the
    /// end of the card.
    ///
    /// # Errors
    /// The first [`ContactCardError`] in that order.
    pub fn decode(bytes: &[u8]) -> Result<Self, ContactCardError> {
        if bytes.len() > MAX_CARD_BYTES {
            return Err(ContactCardError::TooLarge);
        }
        let (header, mut rest) = bytes
            .split_at_checked(FIXED_BYTES)
            .ok_or(ContactCardError::Truncated)?;
        if header[0] != CARD_VERSION {
            return Err(ContactCardError::UnknownVersion);
        }
        let count = usize::from(header[FIXED_BYTES - 1]);
        if count == 0 || count > MAX_CARD_NODES {
            return Err(ContactCardError::InvalidCount);
        }
        let mut account_id = [0_u8; ACCOUNT_ID_LEN];
        account_id.copy_from_slice(&header[1..=ACCOUNT_ID_LEN]);
        let mut nodes = Vec::with_capacity(count);
        for _ in 0..count {
            let (length_field, after) = rest
                .split_at_checked(LENGTH_FIELD_BYTES)
                .ok_or(ContactCardError::Truncated)?;
            let length = usize::from(u16::from_be_bytes([length_field[0], length_field[1]]));
            if !(MIN_ADDRESS_BYTES..=MAX_ADDRESS_BYTES).contains(&length) {
                return Err(ContactCardError::InvalidAddressLength);
            }
            let (binary, after) = after
                .split_at_checked(length)
                .ok_or(ContactCardError::Truncated)?;
            nodes.push(CardNode::at_binary_address(binary)?);
            rest = after;
        }
        let card = Self::checked(account_id, nodes)?;
        if !rest.is_empty() {
            return Err(ContactCardError::TrailingBytes);
        }
        Ok(card)
    }
}

/// The intro nodes of a card or of a made target: the nodes of the directory, the bundle and the
/// intro queue of the recipient.
///
/// A card names no node a `Put` may go to: the node of the recipient's mailbox is the one its
/// grant names (ADR 0021 section 2.16.1), so a mailbox id is never shown to a node a card chose.
pub(crate) struct CardNodes<'a> {
    /// The nodes of the directory, the bundle and the intro queue: every node after the first when
    /// the card has two or more (the first holds the mailbox), the one node otherwise.
    pub(crate) intro: &'a [&'a str],
}

impl<'a> CardNodes<'a> {
    /// The intro nodes of `addresses`, the node addresses of a card the recipient issued, in card
    /// order: the first holds the mailbox, so it is an intro node only when it is the only one.
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] for no address (a card always names one).
    pub(crate) fn of(addresses: &'a [&'a str]) -> Result<Self, SdkError> {
        if addresses.is_empty() {
            return Err(SdkError::NoNodeAddress);
        }
        let intro = addresses.get(1..).filter(|rest| !rest.is_empty());
        Ok(Self {
            intro: intro.unwrap_or(addresses),
        })
    }

    /// The peer id bytes of the node a card address names: the custodian an
    /// intro copy is bound to. `None` for an address that is not a canonical
    /// node address ending in `/p2p/<peer id>`.
    pub(crate) fn peer_id_bytes(address: &str) -> Option<Vec<u8>> {
        crate::linking_code::check_node_address(address)
            .ok()
            .map(|(_address, peer)| peer.to_bytes())
    }

    /// The intro nodes in the one order in which a waiting copy is offered to them and a text
    /// behind it is sealed for them (ADR 0021 section 2.6.2, rule 6): the node whose peer id is
    /// `custodian` first, when it is one of them, then the others in card order. Each is there
    /// once, because no card names a node twice.
    pub(crate) fn starting_at(&self, custodian: Option<&[u8]>) -> Vec<&'a str> {
        let is_custodian = |address: &&str| {
            custodian.is_some_and(|custodian| {
                Self::peer_id_bytes(address).is_some_and(|bytes| bytes == custodian)
            })
        };
        let (mut first, others): (Vec<&'a str>, Vec<&'a str>) =
            self.intro.iter().copied().partition(is_custodian);
        first.extend(others);
        first
    }

    /// Every address of `addresses` as an intro node: a target this device made of a held
    /// contact names the nodes kept with it or this device's directory node, and no node of the
    /// mailbox.
    ///
    /// # Errors
    /// [`SdkError::NoNodeAddress`] for no address.
    pub(crate) fn intro_only(addresses: &'a [&'a str]) -> Result<Self, SdkError> {
        if addresses.is_empty() {
            return Err(SdkError::NoNodeAddress);
        }
        Ok(Self { intro: addresses })
    }
}

#[cfg(test)]
mod tests;
