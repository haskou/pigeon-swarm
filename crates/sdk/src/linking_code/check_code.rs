// SPDX-License-Identifier: AGPL-3.0-only
//! The check code of a linking (ADR 0025 section 9.3, "Check code"): the first
//! 10 bytes of the bundle fingerprint in Crockford base32, 16 symbols shown in
//! 4 groups of 4. The account number of the account being linked is the same
//! form over its `AccountId`.
//!
//! The existing device computes it from the bundle it fetched and verified (E4,
//! E5), never from the code text; the new device from the bundle the node
//! accepted. It covers every byte of the bundle, so another bundle shows another
//! code, also one signed with the same temporary identity key, and the user's
//! comparison is what stops it (ADR 0025 section 2.7, E8).

use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    identity_records::linking_bundle::verified::VerifiedLinkingBundle,
};

use super::crockford;

/// The bytes of the fingerprint or account id that a code shows: 80 bits.
pub const CHECK_CODE_BYTES: usize = 10;

/// The symbols of the check code: `ceil(8 * 10 / 5)`, with no padding bit.
pub const CHECK_CODE_SYMBOLS: usize = 16;

/// The check code of one linking bundle, or the account number of one account.
/// Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckCode([u8; CHECK_CODE_SYMBOLS]);

impl CheckCode {
    /// The account number of `account_id`: what both devices show for the
    /// account being linked.
    #[must_use]
    pub(crate) fn of_crypto(account_id: &AccountId) -> Self {
        Self::of_hash_bytes(account_id.as_bytes())
    }

    /// The account number of `account_id`: what both devices show for the
    /// account being linked.
    #[must_use]
    pub fn of(account_id: &crate::identifiers::AccountId) -> Self {
        Self::of_crypto(account_id.as_crypto())
    }

    /// The check code of `bundle` (ADR 0025 section 9.3). It takes the verified
    /// bundle only, so a fingerprint that came with a pasted code cannot be
    /// shown as one.
    #[must_use]
    pub(crate) fn of_bundle(bundle: &VerifiedLinkingBundle) -> Self {
        Self::of_hash_bytes(bundle.fingerprint().as_bytes())
    }

    /// The code of the 32-byte hash `hash_bytes`.
    pub(crate) fn of_hash_bytes(hash_bytes: &[u8; ACCOUNT_ID_LEN]) -> Self {
        let prefix = hash_bytes.get(..CHECK_CODE_BYTES).unwrap_or_default();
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
            .chunks(crockford::GROUP_SYMBOLS)
            .filter_map(|group| std::str::from_utf8(group).ok())
            .collect();
        groups.join(" ")
    }

    /// Whether the code starts with `symbols`, letters in either case.
    pub(crate) fn starts_with(&self, symbols: impl IntoIterator<Item = char>) -> bool {
        let mut own = self.0.iter();
        symbols.into_iter().all(|symbol| {
            own.next()
                .is_some_and(|byte| char::from(*byte) == symbol.to_ascii_uppercase())
        })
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
    use pigeon_crypto::{
        handle::name::HandleName, identity_records::linking_bundle::bundle::LinkingBundle,
    };

    use super::*;
    use crate::{contact_card::ContactCard, profile::username::AccountHandle};

    const VECTORS: &str = include_str!("../../../crypto/tests/vectors/linking_bundle_v1.txt");

    /// The frozen bundle of the vector file of `pigeon-crypto`.
    fn frozen_bundle() -> VerifiedLinkingBundle {
        let hex = VECTORS
            .lines()
            .find_map(|line| line.strip_prefix("bundle="))
            .expect("the bundle entry");
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
            .collect();
        let bundle = LinkingBundle::parse(&bytes).expect("parses");
        VerifiedLinkingBundle::verify(bundle).expect("the frozen bundle verifies")
    }

    #[test]
    fn the_check_code_of_the_frozen_bundle_is_the_first_ten_bytes_of_its_fingerprint() {
        assert_eq!(
            CheckCode::of_bundle(&frozen_bundle()).to_display_text(),
            "B53H STT7 3EJV Z5DS"
        );
    }

    fn check_code_of(first_bytes: [u8; CHECK_CODE_BYTES]) -> CheckCode {
        let mut bytes = [0_u8; ACCOUNT_ID_LEN];
        bytes[..CHECK_CODE_BYTES].copy_from_slice(&first_bytes);
        CheckCode::of_hash_bytes(&bytes)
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
        assert_eq!(CheckCode::of_hash_bytes(&bytes), first);
    }

    /// The account of a fixed test seed.
    fn account() -> AccountId {
        let seed =
            crate::test_support::seed::from_provisioning(pigeon_crypto::mothers::provisioning_a())
                .unwrap();
        *pigeon_core::account::seed_account_keys(&seed)
            .unwrap()
            .account_id()
    }

    #[test]
    fn a_card_and_the_account_it_names_have_one_account_number() {
        let account = crate::identifiers::AccountId::from_crypto(account());
        let node = format!(
            "/ip4/10.0.0.1/tcp/4001/p2p/{}",
            crate::test_network::fixed_peer_id(1)
        );
        let card = ContactCard::new(&account, &[node]).unwrap();
        assert_eq!(card.account_number(), CheckCode::of(&account));
    }

    #[test]
    fn a_found_username_and_the_account_that_holds_it_have_one_account_number() {
        let account = account();
        let found = AccountHandle {
            account_id: *account.as_bytes(),
            name: HandleName::from_canonical(b"bob").unwrap(),
            version: 1,
            published_at: 1_800_000_000,
        };
        let account = crate::identifiers::AccountId::from_crypto(account);
        assert_eq!(found.account_number(), CheckCode::of(&account));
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
