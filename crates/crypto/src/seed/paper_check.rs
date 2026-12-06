// SPDX-License-Identifier: AGPL-3.0-only
//! The paper-copy check of the seed (ADR 0001 section 2.5.2, "Check my paper
//! copy"): the typed text derives an `AccountId`, which is compared with the
//! account's in full and in constant time.
//!
//! Invariants: the typed text goes through [`Seed::parse_typed`], the one
//! parser of a human seed, so a failed check letter is a format error found
//! before any derivation and compares nothing (section 2.14, "Seed check
//! letters"). The parsed seed lives only for the derivation, and the answer is
//! only [`PaperCheck::Match`], [`PaperCheck::NoMatch`] or a [`SeedError`]:
//! never a partial, per-group or per-character comparison with the stored
//! seed, which this module never reads.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::Seed;
use crate::account::AccountId;
use crate::error::SeedError;
use crate::local_protection::seed_wrap::account_of;

/// The answer of the paper-copy check about the comparison with the account.
/// It carries nothing of the typed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaperCheck {
    /// The typed seed derives the full 32-byte `AccountId` of the account.
    Match,
    /// The typed text is a well-formed seed of another account: it differs
    /// somewhere, and the answer never says where.
    NoMatch,
}

/// Checks a typed paper copy of the seed against `account` (ADR 0001 section
/// 2.5.2): 64 characters, or 80 with the check letters.
///
/// `typed` is taken by value and dropped, so wiped, right after the parse; the
/// parsed seed is dropped right after the derivation. A derivation that fails
/// (HKDF of 32 bytes, which does not) answers `NoMatch`, never `Match`.
///
/// # Errors
///
/// The [`SeedError`] of [`Seed::parse_typed`] for a text that is not a seed;
/// [`SeedError::CheckMismatch`] names the groups whose letter fails. Nothing
/// was derived or compared then.
pub fn check_paper_seed(
    typed: Zeroizing<String>,
    account: &AccountId,
) -> Result<PaperCheck, SeedError> {
    let parsed = Seed::parse_typed(&typed);
    drop(typed);
    let seed = parsed?;
    let derived = account_of(&seed);
    drop(seed);
    let matches =
        derived.is_ok_and(|derived| bool::from(derived.as_bytes().ct_eq(account.as_bytes())));
    Ok(if matches {
        PaperCheck::Match
    } else {
        PaperCheck::NoMatch
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::ACCOUNT_ID_LEN;
    use crate::mothers;
    use crate::seed::check_letters::checked_text;

    /// The 64 characters of a mother seed, as a user types them.
    fn typed_64(provisioning: &[u8; 64]) -> Zeroizing<String> {
        let text = std::str::from_utf8(provisioning).expect("ascii mother seed");
        Zeroizing::new(text.to_owned())
    }

    /// The 80-character form of a mother seed: each group of 4, then its letter.
    fn typed_80(provisioning: &[u8; 64]) -> Zeroizing<String> {
        let checked = checked_text(provisioning);
        let text = std::str::from_utf8(checked.expose()).expect("ascii checked text");
        Zeroizing::new(text.to_owned())
    }

    /// `typed` with the character at `index` replaced by another seed character.
    fn with_one_changed(typed: &Zeroizing<String>, index: usize) -> Zeroizing<String> {
        let mut bytes = typed.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'a' { b'b' } else { b'a' };
        Zeroizing::new(String::from_utf8(bytes).expect("ascii"))
    }

    fn account_a() -> AccountId {
        *mothers::account_keys_a().expect("account A").account_id()
    }

    #[test]
    fn the_64_character_form_of_the_account_seed_matches() {
        let check = check_paper_seed(typed_64(mothers::provisioning_a()), &account_a());

        assert_eq!(check, Ok(PaperCheck::Match));
    }

    #[test]
    fn the_80_character_form_with_the_check_letters_matches() {
        let check = check_paper_seed(typed_80(mothers::provisioning_a()), &account_a());

        assert_eq!(check, Ok(PaperCheck::Match));
    }

    #[test]
    fn one_changed_character_in_the_64_character_form_does_not_match() {
        let typed = with_one_changed(&typed_64(mothers::provisioning_a()), 37);

        let check = check_paper_seed(typed, &account_a());

        assert_eq!(check, Ok(PaperCheck::NoMatch));
    }

    #[test]
    fn one_changed_character_in_the_80_character_form_names_its_group_and_compares_nothing() {
        // Character 1 of group 5 (0-based) sits at 5 * 5 + 1.
        let typed = with_one_changed(&typed_80(mothers::provisioning_a()), 26);

        let Err(SeedError::CheckMismatch { groups }) = check_paper_seed(typed, &account_a()) else {
            panic!("a changed character fails the letter of its group");
        };

        assert_eq!(groups.indexes().collect::<Vec<_>>(), [5]);
    }

    #[test]
    fn another_valid_seed_does_not_match_in_either_form() {
        let account = account_a();

        let plain = check_paper_seed(typed_64(mothers::provisioning_b()), &account);
        let checked = check_paper_seed(typed_80(mothers::provisioning_b()), &account);

        assert_eq!(plain, Ok(PaperCheck::NoMatch));
        assert_eq!(checked, Ok(PaperCheck::NoMatch));
    }

    #[test]
    fn the_whole_32_byte_account_id_is_compared() {
        let derived = *account_a().as_bytes();
        for index in [0, 9, 10, ACCOUNT_ID_LEN - 1] {
            let mut other = derived;
            other[index] ^= 1;

            let check = check_paper_seed(
                typed_64(mothers::provisioning_a()),
                &AccountId::from_stored_bytes(other),
            );

            assert_eq!(check, Ok(PaperCheck::NoMatch), "byte {index}");
        }
    }

    #[test]
    fn a_text_that_is_not_a_seed_is_the_format_error_of_the_parser() {
        let plain = typed_64(mothers::provisioning_a());
        let cases = [
            (Zeroizing::new(plain[..63].to_owned()), SeedError::TooShort),
            (
                Zeroizing::new(format!("{}a", *plain)),
                SeedError::BetweenForms,
            ),
            (
                Zeroizing::new(format!("{}a", *typed_80(mothers::provisioning_a()))),
                SeedError::TooLong,
            ),
            (
                Zeroizing::new(format!("{}_", &plain[..3])),
                SeedError::InvalidCharacter { index: 3 },
            ),
        ];
        for (typed, expected) in cases {
            assert_eq!(check_paper_seed(typed, &account_a()), Err(expected));
        }
    }
}
