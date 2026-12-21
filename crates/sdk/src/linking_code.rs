// SPDX-License-Identifier: AGPL-3.0-only
//! The text code of a device-linking invitation, `psw1` (ADR 0025 section 2.4, spec section 3.2
//! step 1): one writer and one parser, the QR shows the same string.
//!
//! The code holds {node address, temporary id, bundle fingerprint, nonce} and no secret the node
//! does not already see, except the nonce, which only the person who saw the code knows (ADR 0025
//! section 2.8.3 check N4). The payload is `u8 len(node_address) || node_address || temporary_id
//! (32) || fingerprint (32) || nonce (16)`, the address a binary multiaddr that re-encodes to the
//! same bytes and ends in `/p2p/<peer id>`; the text is `PSW1` and its Crockford base32.
//!
//! The parser works in this order, so no work is done on a hostile input before its cheap limits:
//! refuse a raw input over [`MAX_CODE_INPUT_BYTES`] before reading it; drop space, tab, CR, LF and
//! NBSP only (no folding of `I`, `L`, `O`, `U`); the prefix; decode, so one payload has one text
//! form up to case and separators; check the lengths and the canonical multiaddr. A refusal
//! ([`LinkingCodeError::NotALinkingCode`]) never echoes any part of the input.

mod check_code;
#[cfg(test)]
mod tests;

use std::fmt;

pub use check_code::{CHECK_CODE_BYTES, CHECK_CODE_SYMBOLS, CheckCode};
pub use pigeon_new_device::LinkingCodeError;

use libp2p_identity::PeerId;
use multiaddr::{Multiaddr, Protocol};
use pigeon_proto::crockford;
use zeroize::Zeroizing;

use pigeon_crypto::identity_records::linking_bundle::{
    fingerprint::{LINKING_FINGERPRINT_BYTES, LinkingFingerprint},
    temporary::LINKING_NONCE_BYTES,
    temporary_id::{LINKING_TEMPORARY_ID_LEN, LinkingTemporaryId},
};

/// The largest raw input the parser reads (ADR 0025 section 2.4, value LV3).
/// The longest canonical code is 542 characters; the rest of the 1 024 bytes
/// leaves room for grouping spaces, line breaks and two-byte NBSPs.
pub const MAX_CODE_INPUT_BYTES: usize = 1024;

/// The version prefix the writer emits. The parser reads it in either case.
const PREFIX: &str = "PSW1";

/// The shortest node address the code can carry (one length byte, ADR 0025
/// section 2.4, value LV6).
pub(crate) const MIN_ADDRESS_BYTES: usize = 1;

/// The longest node address the code can carry (a `u8` length, value LV6).
pub(crate) const MAX_ADDRESS_BYTES: usize = 255;

/// The symbols per group of the display form.
const DISPLAY_GROUP_SYMBOLS: usize = 4;

/// The bytes of the payload that do not depend on the address: the length
/// byte, the temporary id, the fingerprint and the nonce.
const FIXED_PAYLOAD_BYTES: usize =
    1 + LINKING_TEMPORARY_ID_LEN + LINKING_FINGERPRINT_BYTES + LINKING_NONCE_BYTES;

/// The content of one invitation code.
///
/// Public data except for the nonce, which `Debug` leaves out so that a log
/// line never carries it. The nonce is the one secret of the code (ADR 0025
/// section 2.8.3, N4): its field is a [`Zeroizing`] array, wiped when the code
/// goes away, and the type is what a test holds, not a hand-written
/// `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkingCode {
    node_address: Multiaddr,
    node_peer_id: PeerId,
    temporary_id: [u8; LINKING_TEMPORARY_ID_LEN],
    fingerprint: LinkingFingerprint,
    nonce: Zeroizing<[u8; LINKING_NONCE_BYTES]>,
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
    pub(crate) fn new_crypto(
        node_address: &str,
        temporary_id: &LinkingTemporaryId,
        fingerprint: LinkingFingerprint,
        nonce: [u8; LINKING_NONCE_BYTES],
    ) -> Result<Self, LinkingCodeError> {
        let (node_address, node_peer_id) = check_node_address(node_address)?;
        Ok(Self {
            node_address,
            node_peer_id,
            temporary_id: *temporary_id.as_bytes(),
            fingerprint,
            nonce: Zeroizing::new(nonce),
        })
    }

    /// Builds the code of one invitation from the bytes of the fingerprint of
    /// the bundle.
    ///
    /// # Errors
    ///
    /// [`LinkingCodeError::InvalidNodeAddress`] unless `node_address` is a
    /// multiaddr of 1 to 255 bytes in canonical form whose last component is
    /// `/p2p/<peer id>`.
    pub fn new(
        node_address: &str,
        temporary_id: &crate::identifiers::LinkingTemporaryId,
        fingerprint: [u8; LINKING_FINGERPRINT_BYTES],
        nonce: [u8; LINKING_NONCE_BYTES],
    ) -> Result<Self, LinkingCodeError> {
        // A `[u8; 32]` has the one length `from_bytes` accepts, so the refusal
        // below cannot happen; `pigeon-crypto` offers no constructor from an
        // array that cannot fail.
        let fingerprint = LinkingFingerprint::from_bytes(&fingerprint)
            .map_err(|_| LinkingCodeError::NotALinkingCode)?;
        Self::new_crypto(node_address, temporary_id.as_crypto(), fingerprint, nonce)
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
    ///
    /// **What the text promises.** The buffer is allocated once at its final
    /// size and wiped when it is dropped, as are the payload and symbol
    /// buffers it was built from. The text carries the linking nonce (ADR 0025
    /// section 2.8.3, N4) and no key or seed: whoever reads it knows the nonce,
    /// which expires in 2 minutes and works once (spec section 3.2 step 1).
    /// It does not promise more than that: a copy the caller makes of the text
    /// (a QR image, the clipboard, a UI widget, a binding) is the caller's and
    /// is not wiped, and a move of a `LinkingCode` may leave copies of its
    /// fields on the stack, while the heap text stays where it was written.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let symbols = crockford::encode(&self.payload());
        let mut text = Zeroizing::new(String::with_capacity(PREFIX.len() + symbols.len()));
        text.push_str(PREFIX);
        text.push_str(&symbols);
        text
    }

    /// The same text grouped by four symbols for display. [`Self::parse`] reads
    /// it back to the same code. The text promises what [`Self::to_text`]
    /// promises, and its buffer is allocated once as well.
    #[must_use]
    pub fn to_display_text(&self) -> Zeroizing<String> {
        let text = self.to_text();
        let group_count = text.len().div_ceil(DISPLAY_GROUP_SYMBOLS);
        let mut display = Zeroizing::new(String::with_capacity(
            text.len() + group_count.saturating_sub(1),
        ));
        for (index, group) in text.as_bytes().chunks(DISPLAY_GROUP_SYMBOLS).enumerate() {
            if index > 0 {
                display.push(' ');
            }
            if let Ok(group) = std::str::from_utf8(group) {
                display.push_str(group);
            }
        }
        display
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

    /// The temporary id the code names. It comes from the text and is not
    /// trusted: the existing device compares it with the one it derives from
    /// the fetched bundle.
    #[must_use]
    pub const fn temporary_id(&self) -> &[u8; LINKING_TEMPORARY_ID_LEN] {
        &self.temporary_id
    }

    /// The fingerprint of the bundle the code names.
    #[must_use]
    pub(crate) const fn fingerprint_crypto(&self) -> &LinkingFingerprint {
        &self.fingerprint
    }

    /// The fingerprint of the bundle the code names.
    #[must_use]
    pub const fn fingerprint(&self) -> &[u8; LINKING_FINGERPRINT_BYTES] {
        self.fingerprint.as_bytes()
    }

    /// The linking nonce (ADR 0025 section 2.1). It is secret from everyone
    /// who did not see the code.
    #[must_use]
    pub fn nonce(&self) -> &[u8; LINKING_NONCE_BYTES] {
        &self.nonce
    }

    /// The binary payload of section 2.4, in a buffer that is wiped on drop
    /// and allocated once at its final size (the nonce is in it).
    fn payload(&self) -> Zeroizing<Vec<u8>> {
        let address = self.node_address.as_ref();
        let mut payload = Zeroizing::new(Vec::with_capacity(FIXED_PAYLOAD_BYTES + address.len()));
        // `canonical_address` bounded the length to 255, so it fits the byte.
        payload.push(u8::try_from(address.len()).unwrap_or(u8::MAX));
        payload.extend_from_slice(address);
        payload.extend_from_slice(&self.temporary_id);
        payload.extend_from_slice(self.fingerprint.as_bytes());
        payload.extend_from_slice(self.nonce.as_slice());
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
        let (temporary_id, rest) = rest.split_at(LINKING_TEMPORARY_ID_LEN);
        let (fingerprint, nonce) = rest.split_at(LINKING_FINGERPRINT_BYTES);
        let (node_address, node_peer_id) = canonical_address(address)?;
        Some(Self {
            node_address,
            node_peer_id,
            temporary_id: temporary_id.try_into().ok()?,
            fingerprint: LinkingFingerprint::from_bytes(fingerprint).ok()?,
            nonce: Zeroizing::new(nonce.try_into().ok()?),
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
/// that is neither a separator nor a symbol (parser step 2). The symbols are
/// the nonce in another form, so the buffer is wiped on drop, also on a
/// refusal half way, and allocated once: a kept character is at least one byte
/// of `text`, which the caller has bounded to [`MAX_CODE_INPUT_BYTES`].
fn symbols_of(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut symbols = Zeroizing::new(Vec::with_capacity(text.len()));
    for character in text.chars().filter(|&character| !is_separator(character)) {
        symbols.push(crockford::symbol_value(character)?);
    }
    Some(symbols)
}

/// The characters the parser drops: space, tab, CR, LF and NBSP.
const fn is_separator(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\r' | '\n' | '\u{a0}')
}

/// Checks the `psw1` prefix (parser step 3) and decodes what follows (step 4).
fn payload_after_prefix(symbols: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let prefix = PREFIX
        .chars()
        .map(crockford::symbol_value)
        .collect::<Option<Vec<u8>>>()?;
    let body = symbols.strip_prefix(prefix.as_slice())?;
    crockford::decode(body)
}

/// The one canonical-form check of a node address in binary form, shared by the
/// linking code and the contact card (`contact_card`): there is no second copy
/// to drift apart. The multiaddr of `bytes` and its final peer id, if `bytes` is 1 to 255
/// bytes, parses, re-encodes to exactly the same bytes and ends in `/p2p/<peer
/// id>` (ADR 0025 section 2.4, LV6).
pub(crate) fn canonical_address(bytes: &[u8]) -> Option<(Multiaddr, PeerId)> {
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
