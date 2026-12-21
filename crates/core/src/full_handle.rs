// SPDX-License-Identifier: AGPL-3.0-only
//! Reading a typed full handle `name#SUFFIX` (spec 3.6.8, "Reading a typed
//! full handle"): the one pure parser every client runs before a lookup.
//!
//! The checks run in a fixed order, cheapest first, so no decoding or
//! normalisation touches a hostile input before its limits: 1 the input is at
//! most [`MAX_FULL_HANDLE_INPUT_BYTES`] bytes; 2 ASCII whitespace is dropped
//! at both ends; 3 exactly one ASCII `#` splits the raw text, before any
//! normalisation; 4 the suffix is 16 Crockford symbols, with `-` at all three
//! group spots or none; 5 the name goes through [`HandleName::normalize`].
//! The reserved list is not checked here: a lookup drops every record that
//! fails the verifier. A refusal is a [`FullHandleError`], which carries no
//! byte of the input.

use std::fmt::{self, Write as _};

use pigeon_crypto::handle::index_key::HandleSuffix;
use pigeon_crypto::handle::name::{HandleName, HandleNameError};
use pigeon_proto::crockford;
use pigeon_proto::handle_entry::HANDLE_SUFFIX_BYTES;

/// The most bytes of typed text the parser reads (spec 3.6.8, step 1). The
/// longest input that can pass is 116 bytes: 24 name characters of at most 4
/// bytes, the `#` and 19 suffix characters; the rest leaves room for the
/// whitespace of a pasted handle.
pub const MAX_FULL_HANDLE_INPUT_BYTES: usize = 128;

/// The character between the name and the suffix.
const SEPARATOR: char = '#';

/// The character between two groups of the suffix.
const GROUP_SEPARATOR: char = '-';

/// Symbols in one group of the written suffix.
const GROUP_SYMBOLS: usize = 4;

/// Symbols of a suffix: 80 bits, no padding.
const SUFFIX_SYMBOLS: usize = crockford::symbol_count_for(HANDLE_SUFFIX_BYTES);

/// Characters of a suffix written with its group separators.
const SUFFIX_GROUPED_CHARACTERS: usize = SUFFIX_SYMBOLS + SUFFIX_SYMBOLS / GROUP_SYMBOLS - 1;

/// Why a typed full handle was refused. No variant holds a byte of the input,
/// so the error is safe to log and to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FullHandleError {
    /// The text is longer than [`MAX_FULL_HANDLE_INPUT_BYTES`]; nothing of it
    /// was read.
    #[error("the text is longer than any full handle")]
    TooLong,
    /// The text has no `#`, so it names no suffix.
    #[error("the full handle has no suffix")]
    MissingTag,
    /// The text has more than one `#`.
    #[error("the full handle has more than one #")]
    SeveralSeparators,
    /// The suffix is not 16 symbols of the Crockford alphabet, in one piece or
    /// in four groups of four.
    #[error("the suffix of the full handle is not written as it should be")]
    BadTag,
    /// The name breaks a rule of the format (spec 3.6.3); the same error as a
    /// name typed alone.
    #[error(transparent)]
    Name(#[from] HandleNameError),
}

/// A full handle in its one canonical form: a [`HandleName`] and the 10 bytes
/// of the suffix. Public data.
///
/// Every accepted input gives one pair, so `Display` of the pair is the one
/// canonical text, `name#XXXX-XXXX-XXXX-XXXX` in upper case, and
/// [`FullHandle::parse`] reads it back to the same pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FullHandle {
    name: HandleName,
    suffix: HandleSuffix,
}

impl FullHandle {
    /// The full handle of `name` and `suffix`.
    #[must_use]
    pub const fn new(name: HandleName, suffix: HandleSuffix) -> Self {
        Self { name, suffix }
    }

    /// Reads typed or pasted text by the rule of the module documentation.
    ///
    /// # Errors
    /// The first rule the text breaks, as a [`FullHandleError`].
    pub fn parse(typed: &str) -> Result<Self, FullHandleError> {
        if typed.len() > MAX_FULL_HANDLE_INPUT_BYTES {
            return Err(FullHandleError::TooLong);
        }
        let (name, tag) = typed
            .trim_ascii()
            .split_once(SEPARATOR)
            .ok_or(FullHandleError::MissingTag)?;
        if tag.contains(SEPARATOR) {
            return Err(FullHandleError::SeveralSeparators);
        }
        let suffix = suffix_of_tag(tag)?;
        let name = HandleName::normalize(name)?;
        Ok(Self { name, suffix })
    }

    /// The canonical name.
    #[must_use]
    pub const fn name(&self) -> &HandleName {
        &self.name
    }

    /// The suffix, the first 10 bytes of the account.
    #[must_use]
    pub const fn suffix(&self) -> &HandleSuffix {
        &self.suffix
    }

    /// The name and the suffix, to look up the full-handle key.
    #[must_use]
    pub fn into_parts(self) -> (HandleName, HandleSuffix) {
        (self.name, self.suffix)
    }
}

/// The canonical text: the name, `#` and the suffix in upper case in groups of
/// four joined by `-`.
impl fmt::Display for FullHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name.as_str())?;
        formatter.write_char(SEPARATOR)?;
        let symbols = crockford::encode(self.suffix.as_bytes());
        for (index, symbol) in symbols.chars().enumerate() {
            if index > 0 && index % GROUP_SYMBOLS == 0 {
                formatter.write_char(GROUP_SEPARATOR)?;
            }
            formatter.write_char(symbol)?;
        }
        Ok(())
    }
}

/// The suffix a tag spells (spec 3.6.8, step 4): 16 symbols, or 19 characters
/// with `-` at the 5th, 10th and 15th place and nowhere else.
fn suffix_of_tag(tag: &str) -> Result<HandleSuffix, FullHandleError> {
    let grouped = match tag.len() {
        SUFFIX_SYMBOLS => false,
        SUFFIX_GROUPED_CHARACTERS => true,
        _ => return Err(FullHandleError::BadTag),
    };
    let mut symbols = Vec::with_capacity(SUFFIX_SYMBOLS);
    for (index, character) in tag.chars().enumerate() {
        if grouped && index % (GROUP_SYMBOLS + 1) == GROUP_SYMBOLS {
            if character != GROUP_SEPARATOR {
                return Err(FullHandleError::BadTag);
            }
        } else {
            symbols.push(crockford::symbol_value(character).ok_or(FullHandleError::BadTag)?);
        }
    }
    let bytes = crockford::decode(&symbols).ok_or(FullHandleError::BadTag)?;
    let bytes = <[u8; HANDLE_SUFFIX_BYTES]>::try_from(bytes.as_slice())
        .map_err(|_| FullHandleError::BadTag)?;
    Ok(HandleSuffix::from_bytes(bytes))
}

#[cfg(test)]
mod tests;
