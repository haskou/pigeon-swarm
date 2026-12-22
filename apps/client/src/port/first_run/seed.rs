// SPDX-License-Identifier: AGPL-3.0-only
//! The seed as the backend hands it to the screen, for one display.
//!
//! A [`SeedSheet`] borrows the text from the account library for the length of
//! one call. It cannot be kept: it has a lifetime, and no `Clone`, `Debug` or
//! `Display`. The screen reads its groups inside that call and builds its node
//! from them.

use zeroize::Zeroizing;

use crate::text::spoken::SpokenWords;

/// The number of groups of a seed.
pub const SEED_GROUPS: usize = 16;

pub use crate::secret::{GROUP_CHARACTERS, GROUP_WITH_CHECK_LETTER};

/// The seed text of one display: 16 groups, each four characters and a check
/// letter, with nothing between them.
pub struct SeedSheet<'a> {
    /// The 80 characters, borrowed from the account library.
    text: &'a str,
}

impl<'a> SeedSheet<'a> {
    /// The sheet of `text`, or `None` when `text` is not 80 characters of
    /// lower-case letters and digits. A backend makes it, inside the one call
    /// that shows the seed.
    #[must_use]
    pub(crate) fn new(text: &'a str) -> Option<Self> {
        let well_formed = text.len() == SEED_GROUPS * GROUP_WITH_CHECK_LETTER
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
        well_formed.then_some(Self { text })
    }

    /// The 16 groups, in order.
    pub fn groups(&self) -> impl Iterator<Item = SeedGroup<'a>> + '_ {
        (1_u8..).zip(0..SEED_GROUPS).filter_map(|(number, index)| {
            let start = index * GROUP_WITH_CHECK_LETTER;
            let data = self.text.get(start..start + GROUP_CHARACTERS)?;
            let check = self
                .text
                .get(start + GROUP_CHARACTERS..start + GROUP_WITH_CHECK_LETTER)?;
            Some(SeedGroup {
                number,
                data,
                check,
            })
        })
    }
}

/// One group of the seed on screen.
pub struct SeedGroup<'a> {
    /// Its place, from 1 to 16.
    pub number: u8,
    /// Its four characters.
    pub data: &'a str,
    /// Its check letter, a letter or a digit, as the account library gives it
    /// after the four characters. It is a function of the seed, so it is as
    /// secret as they are, and no code of the client works one out.
    pub check: &'a str,
}

/// The characters of `data` one by one, for a screen reader: `three, m, y,
/// six`. The digit 0 is `zero` and the letter o is `letter o`; the digit 1 is
/// `one` and the letter l is `letter l`. Every other digit is its word and
/// every other character is itself. The words are those of `words`, formatted
/// before any seed existed; this function only picks them and joins them with
/// a separator of its own.
///
/// The result is as secret as `data` is: it is wiped when it is dropped, and it
/// is written into a buffer of its exact size, so no smaller buffer that held a
/// part of it is freed on the way.
#[must_use]
pub fn spell_group(data: &str, words: &SpokenWords) -> Zeroizing<String> {
    let spoken_length =
        |character: char| words.word(character).map_or(character.len_utf8(), str::len);
    let separators = SEPARATOR.len() * data.chars().count().saturating_sub(1);
    let length = data.chars().map(spoken_length).sum::<usize>() + separators;
    let mut spoken = Zeroizing::new(String::with_capacity(length));
    for character in data.chars() {
        if !spoken.is_empty() {
            spoken.push_str(SEPARATOR);
        }
        match words.word(character) {
            Some(word) => spoken.push_str(word),
            None => spoken.push(character),
        }
    }
    spoken
}

/// A group of the seed for a screen reader: its characters as [`spell_group`]
/// says them, then its check letter named as such: `h, g, c, four, check
/// letter: a`.
///
/// Every buffer with a part of the group is of its exact size and wiped when it
/// is dropped, as in [`spell_group`].
#[must_use]
pub fn spell_seed_group(group: &SeedGroup<'_>, words: &SpokenWords) -> Zeroizing<String> {
    let characters = spell_group(group.data, words);
    let check = spell_group(group.check, words);
    let parts = [
        characters.as_str(),
        SEPARATOR,
        words.check_letter(),
        NAME_END,
        check.as_str(),
    ];
    let length = parts.iter().map(|part| part.len()).sum();
    let mut spoken = Zeroizing::new(String::with_capacity(length));
    for part in parts {
        spoken.push_str(part);
    }
    spoken
}

/// What a screen reader hears between two characters of a group.
const SEPARATOR: &str = ", ";

/// What follows the name of the check letter, before the letter.
const NAME_END: &str = ": ";

#[cfg(test)]
mod tests;
