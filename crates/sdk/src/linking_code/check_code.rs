// SPDX-License-Identifier: AGPL-3.0-only
//! The check code of a linking (ADR 0025 section 2.4, "Check code"; spec section
//! 3.2): the first 10 bytes of the temporary id in Crockford base32, 16 symbols
//! shown in 4 groups of 4. The account number of the account being linked is
//! the same form over its `AccountId`.
//!
//! The existing device computes it from the temporary id it **derived** from the
//! bundle it fetched and verified (E5), never from the id the code names.
//! The new device shows the same 80 bits. A code of an attacker's own (its own
//! account, fingerprint and node together) differs here, so the user's
//! comparison is what stops it (ADR 0025 section 2.7, E8).

use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    identity_records::linking_bundle::temporary_id::LinkingTemporaryId,
};

use super::crockford;

/// The bytes of the account id that the check code shows: 80 bits.
pub const CHECK_CODE_BYTES: usize = 10;

/// The symbols of the check code: `ceil(8 * 10 / 5)`, with no padding bit.
pub const CHECK_CODE_SYMBOLS: usize = 16;

/// The symbols per group of the display form.
const GROUP_SYMBOLS: usize = 4;

/// The check code of one temporary id, or the account number of one account.
/// Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckCode([u8; CHECK_CODE_SYMBOLS]);

impl CheckCode {
    /// The account number of `account_id`: what both devices show for the
    /// account being linked.
    #[must_use]
    pub fn of(account_id: &AccountId) -> Self {
        Self::of_id_bytes(account_id.as_bytes())
    }

    /// The check code of the linking temporary identity whose id is
    /// `temporary_id`. A temporary id is never an `AccountId` (spec section
    /// 3.13.7), so it has its own entry.
    #[must_use]
    pub fn of_temporary_id(temporary_id: &LinkingTemporaryId) -> Self {
        Self::of_id_bytes(temporary_id.as_bytes())
    }

    /// The code of the 32-byte id `id_bytes`.
    fn of_id_bytes(id_bytes: &[u8; ACCOUNT_ID_LEN]) -> Self {
        let prefix = id_bytes.get(..CHECK_CODE_BYTES).unwrap_or_default();
        let mut symbols = [b'0'; CHECK_CODE_SYMBOLS];
        for (slot, symbol) in symbols.iter_mut().zip(crockford::encode(prefix).bytes()) {
            *slot = symbol;
        }
        Self(symbols)
    }

    /// The code as shown: four groups of four symbols, upper case, separated
    /// by a space.
    #[must_use]
    pub fn to_display_text(&self) -> String {
        let groups: Vec<&str> = self
            .0
            .chunks(GROUP_SYMBOLS)
            .filter_map(|group| std::str::from_utf8(group).ok())
            .collect();
        groups.join(" ")
    }

    /// Whether `typed` is this code: the 16 symbols in either case, with
    /// spaces, hyphens and line breaks allowed between them. Any other
    /// character, a missing symbol or an extra one is a mismatch (no folding of
    /// `I`, `L`, `O` and `U`, as in the linking code itself).
    #[must_use]
    pub fn matches(&self, typed: &str) -> bool {
        let symbols: Vec<u8> = typed
            .chars()
            .filter(|character| !is_separator(*character))
            .map(|character| character.to_ascii_uppercase())
            .filter_map(|character| u8::try_from(character).ok())
            .collect();
        let every_character_is_ascii = typed
            .chars()
            .filter(|character| !is_separator(*character))
            .all(|character| character.is_ascii());
        every_character_is_ascii && symbols == self.0
    }
}

/// What may sit between the groups of a typed check code.
const fn is_separator(character: char) -> bool {
    matches!(character, ' ' | '-' | '\t' | '\r' | '\n' | '\u{a0}')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_code_of(first_bytes: [u8; CHECK_CODE_BYTES]) -> CheckCode {
        let mut bytes = [0_u8; ACCOUNT_ID_LEN];
        bytes[..CHECK_CODE_BYTES].copy_from_slice(&first_bytes);
        CheckCode::of_id_bytes(&bytes)
    }

    #[test]
    fn the_check_code_is_the_base32_of_the_first_ten_bytes_in_four_groups() {
        // Ten 0xFF bytes are 80 one bits: sixteen symbols of value 31, `Z`.
        let code = check_code_of([0xFF; CHECK_CODE_BYTES]);
        assert_eq!(code.to_display_text(), "ZZZZ ZZZZ ZZZZ ZZZZ");
        let zero = check_code_of([0; CHECK_CODE_BYTES]);
        assert_eq!(zero.to_display_text(), "0000 0000 0000 0000");
    }

    #[test]
    fn only_the_first_ten_bytes_of_the_account_show() {
        let first = check_code_of([7; CHECK_CODE_BYTES]);
        let mut bytes = [0_u8; ACCOUNT_ID_LEN];
        bytes[..CHECK_CODE_BYTES].copy_from_slice(&[7; CHECK_CODE_BYTES]);
        bytes[CHECK_CODE_BYTES] = 0xFF;
        assert_eq!(CheckCode::of_id_bytes(&bytes), first);
    }

    #[test]
    fn a_typed_code_matches_in_either_case_with_any_grouping() {
        let code = check_code_of([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 1, 2]);
        let shown = code.to_display_text();
        assert!(code.matches(&shown));
        assert!(code.matches(&shown.to_lowercase()));
        assert!(code.matches(&shown.replace(' ', "-")));
        assert!(code.matches(&shown.replace(' ', "")));
    }

    #[test]
    fn a_code_that_differs_in_one_symbol_does_not_match() {
        let code = check_code_of([0; CHECK_CODE_BYTES]);
        assert!(!code.matches("0000 0000 0000 0001"));
        assert!(!code.matches("0000 0000 0000 000"));
        assert!(!code.matches("0000 0000 0000 0000 0"));
        assert!(!code.matches(""));
    }

    #[test]
    fn a_letter_outside_the_alphabet_is_not_folded_to_a_digit() {
        let code = check_code_of([0; CHECK_CODE_BYTES]);
        assert!(!code.matches("OOOO 0000 0000 0000"));
        assert!(!code.matches("0000 0000 0000 \u{ff10}000"));
    }
}
