// SPDX-License-Identifier: AGPL-3.0-only
//! The text form of a contact card: the bytes of the card in lowercase hex.
//!
//! The account library gives a card as bytes and has no text form yet
//! (PS-1837, need G9). Until it has one, the client writes the bytes as hex
//! and reads them back the same way. The text carries no more than the card:
//! public data, an account id and node addresses.
//!
//! Reading is strict and bounded: every ASCII space and line break is dropped,
//! anything else must be a hex digit, and a text longer than the largest card
//! is refused before a byte of it is decoded. The account library then reads
//! the bytes as a card ([`ContactCard::decode`]); this is the only place in
//! the client that does.

use pigeon_sdk::contact_card::MAX_CARD_BYTES;
use pigeon_sdk::{ContactCard, ContactCardError, lowercase_hex};

use crate::port::chat::PasteFault;

/// The hex digits of the largest card.
const MAX_TEXT_DIGITS: usize = 2 * MAX_CARD_BYTES;

/// The text form of `card`.
pub(super) fn encode(card: &ContactCard) -> String {
    lowercase_hex(&card.encode())
}

/// The card the text `pasted` is the text form of.
pub(super) fn decode(pasted: &str) -> Result<ContactCard, PasteFault> {
    let bytes = bytes_of(pasted)?;
    ContactCard::decode(&bytes).map_err(paste_fault)
}

/// The bytes the hex text `pasted` stands for.
fn bytes_of(pasted: &str) -> Result<Vec<u8>, PasteFault> {
    let mut digits = Vec::new();
    for c in pasted.chars().filter(|c| !c.is_ascii_whitespace()) {
        if digits.len() == MAX_TEXT_DIGITS {
            return Err(PasteFault::TooLarge);
        }
        let digit = c.to_digit(16).ok_or(PasteFault::NotACard)?;
        digits.push(u8::try_from(digit).map_err(|_| PasteFault::NotACard)?);
    }
    if digits.is_empty() || digits.len() % 2 != 0 {
        return Err(PasteFault::NotACard);
    }
    let (pairs, _) = digits.as_chunks::<2>();
    Ok(pairs.iter().map(|[high, low]| (high << 4) | low).collect())
}

/// Why the account library did not read the bytes as a card. The error type
/// is open (`non_exhaustive`): the one wildcard arm takes the address faults
/// (`InvalidAddressLength`, `InvalidAddress`, `DuplicateNode`) and any variant
/// the library adds, as an address that cannot be used.
const fn paste_fault(error: ContactCardError) -> PasteFault {
    match error {
        ContactCardError::TooLarge => PasteFault::TooLarge,
        ContactCardError::Truncated => PasteFault::Truncated,
        ContactCardError::UnknownVersion => PasteFault::UnknownVersion,
        ContactCardError::InvalidCount => PasteFault::InvalidCount,
        ContactCardError::TrailingBytes => PasteFault::TrailingBytes,
        _ => PasteFault::Unusable,
    }
}

#[cfg(test)]
mod tests;
