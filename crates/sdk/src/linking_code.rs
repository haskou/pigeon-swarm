// SPDX-License-Identifier: AGPL-3.0-only
//! The text code of a device-linking invitation, `psw1` (ADR 0025 section 2.4,
//! spec section 3.2 step 1). The QR shows the same string, so there is one
//! writer and one parser.
//!
//! The code holds {node address, temporary `AccountId`, bundle fingerprint,
//! nonce} and no secret the node does not already see, except the nonce, which
//! only the person who saw the code knows (ADR 0025 section 2.8.3 check N4).
//!
//! **Binary payload** (the bytes after the version prefix):
//!
//! ```text
//! u8 len(node_address) (1..=255) || node_address || temporary_account_id (32)
//!   || fingerprint (32) || linking_nonce (16)
//! ```
//!
//! `node_address` is a binary multiaddr that re-encodes to exactly the same
//! bytes and whose last component is `/p2p/<peer id>`. The text is `PSW1`
//! followed by the Crockford base32 of the payload (the private `crockford` module).
//!
//! **The parser, in this order** (so no work is done on a hostile input before
//! its cheap limits):
//!
//! 1. refuse a raw input longer than [`MAX_CODE_INPUT_BYTES`] before reading it;
//! 2. drop space, tab, CR, LF and NBSP only; any other character outside the
//!    alphabet is refused (no folding of `I`, `L`, `O`, `U`);
//! 3. the first four kept characters are `psw1` in either case;
//! 4. decode the rest: one payload has one text form, up to case and
//!    separators;
//! 5. check the fields: the length byte, the exact total length, the canonical
//!    multiaddr with a final peer id.
//!
//! A refusal is [`LinkingCodeError::NotALinkingCode`], which carries nothing of
//! the input: it never echoes the text or a part of it.

mod check_code;
mod crockford;
#[cfg(test)]
mod tests;

use std::fmt;

pub use check_code::{CHECK_CODE_BYTES, CHECK_CODE_SYMBOLS, CheckCode};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use zeroize::{Zeroize, Zeroizing};

use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    identity_records::linking_bundle::{
        fingerprint::{LINKING_FINGERPRINT_BYTES, LinkingFingerprint},
        temporary::LINKING_NONCE_BYTES,
    },
};

/// The largest raw input the parser reads (ADR 0025 section 2.4, value LV3).
/// The longest canonical code is 542 characters; the rest of the 1 024 bytes
/// leaves room for grouping spaces, line breaks and two-byte NBSPs.
pub const MAX_CODE_INPUT_BYTES: usize = 1024;

/// The version prefix the writer emits. The parser reads it in either case.
const PREFIX: &str = "PSW1";

/// The shortest node address the code can carry (one length byte, ADR 0025
/// section 2.4, value LV6).
const MIN_ADDRESS_BYTES: usize = 1;

/// The longest node address the code can carry (a `u8` length, value LV6).
const MAX_ADDRESS_BYTES: usize = 255;

/// The symbols per group of the display form.
const DISPLAY_GROUP_SYMBOLS: usize = 4;

/// The bytes of the payload that do not depend on the address: the length
/// byte, the account, the fingerprint and the nonce.
const FIXED_PAYLOAD_BYTES: usize =
    1 + ACCOUNT_ID_LEN + LINKING_FINGERPRINT_BYTES + LINKING_NONCE_BYTES;

/// Why a code could not be read or built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkingCodeError {
    /// The text is not a valid linking code. It names no reason and carries no
    /// part of the input (ADR 0025 section 2.4, parser rule 6).
    #[error("this is not a valid linking code")]
    NotALinkingCode,
    /// The node address cannot go into a code: it is not a canonical multiaddr
    /// of 1 to 255 bytes ending in `/p2p/<peer id>`.
    #[error("the node address cannot be written into a linking code")]
    InvalidNodeAddress,
}

/// The content of one invitation code.
///
/// Public data except for the nonce, which `Debug` leaves out so that a log
/// line never carries it.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkingCode {
    node_address: Multiaddr,
    node_peer_id: PeerId,
    account_id: [u8; ACCOUNT_ID_LEN],
    fingerprint: LinkingFingerprint,
    nonce: [u8; LINKING_NONCE_BYTES],
}

/// The nonce is the one secret of the code (ADR 0025 section 2.8.3, N4): it is
/// wiped when the code goes away. The other fields are public data.
impl Drop for LinkingCode {
    fn drop(&mut self) {
        self.nonce.zeroize();
    }
}

impl fmt::Debug for LinkingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkingCode")
            .field("node_peer_id", &self.node_peer_id)
            .finish_non_exhaustive()
    }
}

impl LinkingCode {
    /// Builds the code of one invitation.
    ///
    /// # Errors
    ///
    /// [`LinkingCodeError::InvalidNodeAddress`] unless `node_address` is a
    /// multiaddr of 1 to 255 bytes in canonical form whose last component is
    /// `/p2p/<peer id>`.
    pub fn new(
        node_address: &str,
        account_id: &AccountId,
        fingerprint: LinkingFingerprint,
        nonce: [u8; LINKING_NONCE_BYTES],
    ) -> Result<Self, LinkingCodeError> {
        let (node_address, node_peer_id) = check_node_address(node_address)?;
        Ok(Self {
            node_address,
            node_peer_id,
            account_id: *account_id.as_bytes(),
            fingerprint,
            nonce,
        })
    }

    /// Reads a code typed, pasted or scanned (the QR carries the same text).
    ///
    /// # Errors
    ///
    /// [`LinkingCodeError::NotALinkingCode`] for every refusal, whatever the
    /// reason; the error carries nothing of `text`.
    pub fn parse(text: &str) -> Result<Self, LinkingCodeError> {
        if text.len() > MAX_CODE_INPUT_BYTES {
            return Err(LinkingCodeError::NotALinkingCode);
        }
        let symbols = symbols_of(text).ok_or(LinkingCodeError::NotALinkingCode)?;
        let payload = payload_after_prefix(&symbols).ok_or(LinkingCodeError::NotALinkingCode)?;
        Self::from_payload(&payload).ok_or(LinkingCodeError::NotALinkingCode)
    }

    /// The text of the code (and the content of its QR): `PSW1` and the
    /// base32 symbols in upper case, without separators.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = String::from(PREFIX);
        // The payload holds the nonce, so its buffer is wiped too.
        text.push_str(&crockford::encode(&Zeroizing::new(self.payload())));
        text
    }

    /// The same text grouped by four symbols for display. [`Self::parse`] reads
    /// it back to the same code.
    #[must_use]
    pub fn to_display_text(&self) -> String {
        let text = self.to_text();
        let groups: Vec<&str> = text
            .as_bytes()
            .chunks(DISPLAY_GROUP_SYMBOLS)
            .filter_map(|group| std::str::from_utf8(group).ok())
            .collect();
        groups.join(" ")
    }

    /// The node address of the code, a multiaddr whose last component is the
    /// node's peer id. It is a hint; the peer id is what authenticates the node
    /// (ADR 0025 section 2.7, E2).
    #[must_use]
    pub const fn node_address(&self) -> &Multiaddr {
        &self.node_address
    }

    /// The peer id the node of the code must prove (ADR 0025 section 2.7, E2).
    #[must_use]
    pub const fn node_peer_id(&self) -> &PeerId {
        &self.node_peer_id
    }

    /// The temporary `AccountId` the code names. It comes from the text and is
    /// not trusted: the existing device compares it with the one it derives
    /// from the fetched bundle.
    #[must_use]
    pub const fn account_id(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account_id
    }

    /// The fingerprint of the bundle the code names.
    #[must_use]
    pub const fn fingerprint(&self) -> &LinkingFingerprint {
        &self.fingerprint
    }

    /// The linking nonce (ADR 0025 section 2.1). It is secret from everyone
    /// who did not see the code.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; LINKING_NONCE_BYTES] {
        &self.nonce
    }

    /// The binary payload of section 2.4.
    fn payload(&self) -> Vec<u8> {
        let address = self.node_address.as_ref();
        let mut payload = Vec::with_capacity(FIXED_PAYLOAD_BYTES + address.len());
        // `canonical_address` bounded the length to 255, so it fits the byte.
        payload.push(u8::try_from(address.len()).unwrap_or(u8::MAX));
        payload.extend_from_slice(address);
        payload.extend_from_slice(&self.account_id);
        payload.extend_from_slice(self.fingerprint.as_bytes());
        payload.extend_from_slice(&self.nonce);
        payload
    }

    /// Checks the fields of a decoded payload (parser step 5).
    fn from_payload(payload: &[u8]) -> Option<Self> {
        let (&address_length, rest) = payload.split_first()?;
        let address_length = usize::from(address_length);
        if !(MIN_ADDRESS_BYTES..=MAX_ADDRESS_BYTES).contains(&address_length)
            || payload.len() != FIXED_PAYLOAD_BYTES + address_length
        {
            return None;
        }
        let (address, rest) = rest.split_at(address_length);
        let (account_id, rest) = rest.split_at(ACCOUNT_ID_LEN);
        let (fingerprint, nonce) = rest.split_at(LINKING_FINGERPRINT_BYTES);
        let (node_address, node_peer_id) = canonical_address(address)?;
        Some(Self {
            node_address,
            node_peer_id,
            account_id: account_id.try_into().ok()?,
            fingerprint: LinkingFingerprint::from_bytes(fingerprint).ok()?,
            nonce: nonce.try_into().ok()?,
        })
    }
}

/// Checks that `text` is a node address a code can carry and returns it with its
/// final peer id. A caller that publishes a bundle first checks the address
/// here, so that no invitation is published for an address that cannot go into
/// its code.
///
/// # Errors
///
/// [`LinkingCodeError::InvalidNodeAddress`] unless `text` is a multiaddr of 1
/// to 255 bytes in canonical form whose last component is `/p2p/<peer id>`.
pub fn check_node_address(text: &str) -> Result<(Multiaddr, PeerId), LinkingCodeError> {
    let address: Multiaddr = text
        .parse()
        .map_err(|_| LinkingCodeError::InvalidNodeAddress)?;
    canonical_address(address.as_ref()).ok_or(LinkingCodeError::InvalidNodeAddress)
}

/// The value of every kept character of `text`, or `None` for a character
/// that is neither a separator nor a symbol (parser step 2).
fn symbols_of(text: &str) -> Option<Vec<u8>> {
    text.chars()
        .filter(|&character| !is_separator(character))
        .map(crockford::symbol_value)
        .collect()
}

/// The characters the parser drops: space, tab, CR, LF and NBSP.
const fn is_separator(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\r' | '\n' | '\u{a0}')
}

/// Checks the `psw1` prefix (parser step 3) and decodes what follows (step 4).
fn payload_after_prefix(symbols: &[u8]) -> Option<Vec<u8>> {
    let prefix = PREFIX
        .chars()
        .map(crockford::symbol_value)
        .collect::<Option<Vec<u8>>>()?;
    let body = symbols.strip_prefix(prefix.as_slice())?;
    crockford::decode(body)
}

/// The multiaddr of `bytes` and its final peer id, if `bytes` is 1 to 255
/// bytes, parses, re-encodes to exactly the same bytes and ends in `/p2p/<peer
/// id>` (ADR 0025 section 2.4, LV6).
fn canonical_address(bytes: &[u8]) -> Option<(Multiaddr, PeerId)> {
    if !(MIN_ADDRESS_BYTES..=MAX_ADDRESS_BYTES).contains(&bytes.len()) {
        return None;
    }
    let address = Multiaddr::try_from(bytes.to_vec()).ok()?;
    let mut rebuilt = Multiaddr::empty();
    for protocol in &address {
        rebuilt.push(protocol);
    }
    if rebuilt.as_ref() != bytes {
        return None;
    }
    match address.iter().last() {
        Some(Protocol::P2p(peer_id)) => Some((address, peer_id)),
        _ => None,
    }
}
