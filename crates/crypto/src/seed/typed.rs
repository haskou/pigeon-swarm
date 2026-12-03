// SPDX-License-Identifier: AGPL-3.0-only
//! The normalizer of typed or pasted seed characters (spec §3.13.1, ADR 0001
//! section 2.2).
//!
//! The only parser of human-entered seed text: [`crate::seed::Seed::parse_typed`]
//! uses it for a whole seed (64 characters, or 80 with the check letters) and
//! the creation flow for the confirmation answer (one display group of 4, or 5
//! with its letter, ADR 0001 section 2.14, row "Seed confirmation").

use super::check_letters::{self, CHECKED_SEED_LEN};
use super::{SEED_LEN, is_seed_byte};
use crate::error::SeedError;
use crate::secret::Secret;

/// The fewest kept characters between the two typed forms (spec §3.13.1).
const FIRST_BETWEEN_FORMS: usize = 65;

/// The most kept characters between the two typed forms (spec §3.13.1).
const LAST_BETWEEN_FORMS: usize = 79;

// The between-forms counts are exactly those after the 64 form and before the
// 80 form; a change of either form fails the build.
const _: () = assert!(FIRST_BETWEEN_FORMS == SEED_LEN + 1);
const _: () = assert!(LAST_BETWEEN_FORMS == CHECKED_SEED_LEN - 1);

/// The separators that typed input may contain and that do not count (ADR 0001
/// section 2.2 table, pinned list of amendment A1): space, tab, LF, CR, no-break space,
/// hyphen-minus and the Unicode hyphens and dashes U+2010 to U+2015.
///
/// Part of the frozen format: the set may only be **widened**, by an ADR
/// addendum, never narrowed. The test `normalizer_classification_is_pinned`
/// fails on any change that is not made in the test literals too.
const SEPARATORS: [char; 12] = [
    '\u{0020}', '\u{0009}', '\u{000A}', '\u{000D}', '\u{00A0}', '\u{002D}', '\u{2010}', '\u{2011}',
    '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}',
];

/// What the typed-input normalizer does with one Unicode scalar (ADR 0001 section 2.2).
enum TypedClass {
    /// Kept as this canonical byte of `[0-9a-z]`.
    Kept(u8),
    /// A separator: skipped, not counted.
    Skipped,
    /// Anything else: the input is refused.
    Rejected,
}

/// Classifies one scalar of typed input. ASCII case mapping only (non-rule 2):
/// `u8::try_from` keeps U+0000 to U+00FF, of which only `0-9`, `a-z` and
/// `A-Z` are kept, so U+212A (Kelvin) and U+0130 are refused, never folded.
fn classify_typed(character: char) -> TypedClass {
    if SEPARATORS.contains(&character) {
        return TypedClass::Skipped;
    }
    match u8::try_from(character) {
        Ok(byte) if is_seed_byte(byte) => TypedClass::Kept(byte),
        Ok(byte) if byte.is_ascii_uppercase() => TypedClass::Kept(byte.to_ascii_lowercase()),
        _ => TypedClass::Rejected,
    }
}

/// Normalizes `input` into at most `N` canonical bytes written in place into
/// `out`, by the rules of section 2.2, and returns how many were kept: read
/// left to right one scalar at a time, keep `[0-9a-z]`, ASCII-lowercase
/// `A-Z`, skip `SEPARATORS`, refuse anything else. `out` is the caller's
/// zeroizing block: it holds the kept characters, also on an error, and the
/// caller's drop wipes it. The caller decides what each count means.
///
/// # Errors
///
/// [`SeedError::InvalidCharacter`] with the 0-based character index of the
/// first refused scalar; [`SeedError::TooLong`] at the `N + 1`-th kept
/// character, where reading stops (nothing is truncated). No error carries a
/// character of the input (point 4).
pub(crate) fn normalize_typed<const N: usize>(
    input: &str,
    out: &mut [u8; N],
) -> Result<usize, SeedError> {
    let mut kept = 0_usize;
    for (index, character) in input.chars().enumerate() {
        match classify_typed(character) {
            TypedClass::Skipped => {}
            TypedClass::Rejected => return Err(SeedError::InvalidCharacter { index }),
            TypedClass::Kept(byte) => {
                let Some(slot) = out.get_mut(kept) else {
                    return Err(SeedError::TooLong);
                };
                *slot = byte;
                kept += 1;
            }
        }
    }
    Ok(kept)
}

/// Reads a typed seed into the 64 canonical bytes of `seed` (spec §3.13.1):
/// exactly 64 kept characters are the seed itself; exactly 80 are the seed
/// with its check letters (`check_letters`), verified here. The kept
/// characters pass through an 80-byte zeroizing buffer, wiped on every path.
///
/// # Errors
///
/// Those of [`normalize_typed`]; [`SeedError::TooShort`] below 64 kept
/// characters, [`SeedError::BetweenForms`] from 65 to 79, and
/// [`SeedError::CheckMismatch`] for 80 with a failing letter.
pub(crate) fn read_typed_seed(input: &str, seed: &mut [u8; SEED_LEN]) -> Result<(), SeedError> {
    let mut typed = Secret::<[u8; CHECKED_SEED_LEN]>::zeroed();
    let kept = normalize_typed(input, typed.fill_in_place())?;
    match kept {
        0..SEED_LEN => Err(SeedError::TooShort),
        SEED_LEN => {
            seed.copy_from_slice(&typed.expose()[..SEED_LEN]);
            Ok(())
        }
        FIRST_BETWEEN_FORMS..=LAST_BETWEEN_FORMS => Err(SeedError::BetweenForms),
        CHECKED_SEED_LEN => check_letters::read_checked(typed.expose(), seed),
        // `normalize_typed` stops at the 81st kept character, so no count is
        // left here; answer as that stop does, never panic.
        _ => Err(SeedError::TooLong),
    }
}
