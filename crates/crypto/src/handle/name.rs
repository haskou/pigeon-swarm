// SPDX-License-Identifier: AGPL-3.0-only
//! The username validator (spec 3.6.3): typed text is normalised (Unicode
//! NFKC, then Unicode default case folding) and then checked; a received name
//! is only checked, never normalised, so it must already be canonical.
//!
//! The rules, in the order `check_canonical` runs them: 3 to 24 characters;
//! no `@` (an email shape); only `a-z`, `0-9`, `_` and `.`, so letters of other
//! scripts are refused, never mapped (no Cyrillic or Greek lookalike can exist
//! in a name); starts with `a-z`; does not end with `.` or `_`; no two of `.`
//! and `_` in a row; fewer than 7 digits (a phone shape). Reserved names come
//! from the validated config ([`ReservedNames`]), never from a constant here.

use std::fmt;

use pigeon_proto::handle_entry::{MAX_HANDLE_NAME_BYTES, MIN_HANDLE_NAME_BYTES};
use unicode_normalization::UnicodeNormalization as _;

/// Most digits a name may hold: 7 or more read as a phone number (spec 3.6.3).
const MAX_DIGITS: usize = 6;

/// A username in its one canonical form: 3 to 24 ASCII characters that pass
/// every rule of spec 3.6.3 except the reserved list. Public data.
///
/// This is the only form that is signed, stored, hashed and compared.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HandleName(String);

impl HandleName {
    /// The canonical name of typed text: NFKC, then case folding, then the
    /// rules. Full-width and other compatibility characters fold to ASCII
    /// first (`ａｌｉｃｅ` is `alice`).
    ///
    /// # Errors
    ///
    /// The first rule the normalised text breaks. Text that grows past 24
    /// characters is refused as soon as it does, so long input costs little.
    pub fn normalize(typed: &str) -> Result<Self, HandleNameError> {
        let mut folded = String::new();
        for character in typed.nfkc() {
            push_case_folded(&mut folded, character);
            if folded.chars().count() > MAX_HANDLE_NAME_BYTES {
                return Err(HandleNameError::TooLong);
            }
        }
        check_canonical(&folded)?;
        Ok(Self(folded))
    }

    /// The name of received bytes, which must already be canonical: they are
    /// checked and never normalised (spec 3.6.3, "Canonical form").
    ///
    /// # Errors
    ///
    /// [`HandleNameError::InvalidCharacter`] for bytes that are not UTF-8,
    /// otherwise the first rule the name breaks.
    pub fn from_canonical(bytes: &[u8]) -> Result<Self, HandleNameError> {
        let text = std::str::from_utf8(bytes).map_err(|_| HandleNameError::InvalidCharacter)?;
        check_canonical(text)?;
        Ok(Self(text.to_owned()))
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name as bytes, as it is signed and hashed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// The name itself: a username is public.
impl fmt::Debug for HandleName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("HandleName").field(&self.0).finish()
    }
}

/// Pushes the Unicode default case folding of `character` (spec 3.6.3).
///
/// The standard lowercase mapping gives the same result as the folding for
/// every character whose folding can pass the rules, except `ß` and `ẞ`,
/// which fold to `ss`. Those two are mapped here; every other result that
/// differs is not ASCII and the rules refuse it. The test
/// `every_code_point_folds_to_the_same_name_characters_as_the_unicode_reference`
/// holds this claim for every code point after NFKC.
fn push_case_folded(out: &mut String, character: char) {
    match character {
        'ß' | 'ẞ' => out.push_str("ss"),
        _ => out.extend(character.to_lowercase()),
    }
}

/// The one check of the rules of spec 3.6.3, on text that should already be
/// canonical. See the module documentation for the order.
fn check_canonical(name: &str) -> Result<(), HandleNameError> {
    let length = name.chars().count();
    if length < MIN_HANDLE_NAME_BYTES {
        return Err(HandleNameError::TooShort);
    }
    if length > MAX_HANDLE_NAME_BYTES {
        return Err(HandleNameError::TooLong);
    }
    if name.contains('@') {
        return Err(HandleNameError::EmailShape);
    }
    if !name.bytes().all(is_name_byte) {
        return Err(HandleNameError::InvalidCharacter);
    }
    let bytes = name.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_lowercase) {
        return Err(HandleNameError::MustStartWithLetter);
    }
    if bytes.last().is_some_and(|last| is_separator(*last)) {
        return Err(HandleNameError::EndsWithSeparator);
    }
    if bytes
        .windows(2)
        .any(|pair| is_separator(pair[0]) && is_separator(pair[1]))
    {
        return Err(HandleNameError::ConsecutiveSeparators);
    }
    if bytes.iter().filter(|byte| byte.is_ascii_digit()).count() > MAX_DIGITS {
        return Err(HandleNameError::PhoneShape);
    }
    Ok(())
}

/// `a-z`, `0-9`, `_` or `.`.
const fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || is_separator(byte)
}

/// `.` or `_`.
const fn is_separator(byte: u8) -> bool {
    byte == b'.' || byte == b'_'
}

/// The reserved names (spec 3.6.3): a value of the validated config, refused
/// at publication and by every verifier. Each entry is a canonical name and
/// none is listed twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedNames(Vec<HandleName>);

impl ReservedNames {
    /// The list of the config.
    ///
    /// # Errors
    ///
    /// [`ReservedNamesError::NotCanonical`] for an entry that is not a
    /// canonical name (it could never match one, so the config is wrong);
    /// [`ReservedNamesError::Duplicate`] for an entry listed twice.
    pub fn new<I>(names: I) -> Result<Self, ReservedNamesError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut list: Vec<HandleName> = Vec::new();
        for (index, name) in names.into_iter().enumerate() {
            let name = HandleName::from_canonical(name.as_ref().as_bytes())
                .map_err(|reason| ReservedNamesError::NotCanonical { index, reason })?;
            if list.contains(&name) {
                return Err(ReservedNamesError::Duplicate { index });
            }
            list.push(name);
        }
        Ok(Self(list))
    }

    /// The names as text, in the order of the config. A reader that looks for names that only
    /// look like one of them compares by a rule of its own; [`ReservedNames::check`] is the one
    /// that refuses.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(HandleName::as_str)
    }

    /// Refuses a reserved name.
    ///
    /// # Errors
    ///
    /// [`HandleNameError::Reserved`] when `name` is in the list.
    pub fn check(&self, name: &HandleName) -> Result<(), HandleNameError> {
        if self.0.contains(name) {
            Err(HandleNameError::Reserved)
        } else {
            Ok(())
        }
    }
}

/// Why a username was refused (spec 3.6.3). Carries no part of the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandleNameError {
    /// Fewer than 3 characters.
    #[error("the username is shorter than 3 characters")]
    TooShort,
    /// More than 24 characters.
    #[error("the username is longer than 24 characters")]
    TooLong,
    /// It holds an `@`: an email address is never a username.
    #[error("the username looks like an email address")]
    EmailShape,
    /// A character other than `a-z`, `0-9`, `_` and `.` (after normalising,
    /// for typed text), or bytes that are not UTF-8.
    #[error("the username holds a character other than a-z, 0-9, _ and .")]
    InvalidCharacter,
    /// The first character is not `a-z`.
    #[error("the username does not start with a letter")]
    MustStartWithLetter,
    /// The last character is `.` or `_`.
    #[error("the username ends with . or _")]
    EndsWithSeparator,
    /// Two of `.` and `_` in a row.
    #[error("the username has two separators in a row")]
    ConsecutiveSeparators,
    /// 7 or more digits: it could be read as a phone number.
    #[error("the username looks like a phone number")]
    PhoneShape,
    /// The name is on the reserved list of the config.
    #[error("the username is reserved")]
    Reserved,
}

/// Why a reserved-name list of the config was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReservedNamesError {
    /// The entry at `index` is not a canonical name.
    #[error("reserved name {index} is not a canonical username")]
    NotCanonical {
        /// Position of the entry in the list.
        index: usize,
        /// The rule it breaks.
        #[source]
        reason: HandleNameError,
    },
    /// The entry at `index` repeats an earlier one.
    #[error("reserved name {index} is listed twice")]
    Duplicate {
        /// Position of the second entry.
        index: usize,
    },
}

#[cfg(test)]
mod tests;
