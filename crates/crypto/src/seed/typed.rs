// SPDX-License-Identifier: AGPL-3.0-only
//! The normalizer of typed or pasted seed characters (ADR 0001 section 2.2).
//!
//! The only parser of human-entered seed text: [`crate::seed::Seed::parse_typed`]
//! uses it for a whole seed (64 characters) and the creation flow for the
//! confirmation answer (one display group, spec §1 "Seed confirmation").

use super::is_seed_byte;
use crate::error::SeedError;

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

/// Normalizes `input` into exactly `N` canonical bytes written in place into
/// `out`, by the rules of section 2.2: read left to right one scalar at a
/// time, keep `[0-9a-z]`, ASCII-lowercase `A-Z`, skip `SEPARATORS`, refuse
/// anything else. `out` is the caller's zeroizing block: on an error it may
/// hold a prefix of the kept characters, which the caller's drop wipes.
///
/// # Errors
///
/// [`SeedError::InvalidCharacter`] with the 0-based character index of the
/// first refused scalar; [`SeedError::TooLong`] at the `N + 1`-th kept
/// character; [`SeedError::TooShort`] if fewer than `N` were kept. No error
/// carries a character of the input (point 4).
pub(crate) fn normalize_typed<const N: usize>(
    input: &str,
    out: &mut [u8; N],
) -> Result<(), SeedError> {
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
    if kept < N {
        return Err(SeedError::TooShort);
    }
    Ok(())
}
