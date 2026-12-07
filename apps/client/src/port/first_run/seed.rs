// SPDX-License-Identifier: AGPL-3.0-only
//! The seed as the backend hands it to the screen, for one display.
//!
//! A [`SeedSheet`] borrows the text from the account library for the length of
//! one call. It cannot be kept: it has a lifetime, and no `Clone`, `Debug` or
//! `Display`. The screen reads its groups inside that call and builds its node
//! from them.

use zeroize::Zeroizing;

/// The number of groups of a seed.
pub const SEED_GROUPS: usize = 16;

pub use crate::secret::GROUP_CHARACTERS;

/// The characters of a group in the display text: the four of the group, then
/// its check letter.
const GROUP_TEXT_LEN: usize = GROUP_CHARACTERS + 1;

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
        let well_formed = text.len() == SEED_GROUPS * GROUP_TEXT_LEN
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
        well_formed.then_some(Self { text })
    }

    /// The 16 groups, in order.
    pub fn groups(&self) -> impl Iterator<Item = SeedGroup<'a>> + '_ {
        (1_u8..).zip(0..SEED_GROUPS).filter_map(|(number, index)| {
            let start = index * GROUP_TEXT_LEN;
            let data = self.text.get(start..start + GROUP_CHARACTERS)?;
            let check = self
                .text
                .get(start + GROUP_CHARACTERS..start + GROUP_TEXT_LEN)?;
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
    /// Its four characters: what the person writes down.
    pub data: &'a str,
    /// Its check letter, as the account library gives it after the four
    /// characters.
    pub check: &'a str,
}

/// The characters of `data` one by one, for a screen reader: `three, m, y,
/// six`. The digit 0 is `zero` and the letter o is `letter o`; the digit 1 is
/// `one` and the letter l is `letter l`. Every other digit is its word and
/// every other character is itself.
///
/// The result is as secret as `data` is: it is wiped when it is dropped, and it
/// is written into a buffer of its exact size, so no smaller buffer that held a
/// part of it is freed on the way.
#[must_use]
pub fn spell_group(data: &str) -> Zeroizing<String> {
    let spoken_length =
        |character: char| spoken_name(character).map_or(character.len_utf8(), str::len);
    let separators = SEPARATOR.len() * data.chars().count().saturating_sub(1);
    let length = data.chars().map(spoken_length).sum::<usize>() + separators;
    let mut spoken = Zeroizing::new(String::with_capacity(length));
    for character in data.chars() {
        if !spoken.is_empty() {
            spoken.push_str(SEPARATOR);
        }
        match spoken_name(character) {
            Some(name) => spoken.push_str(name),
            None => spoken.push(character),
        }
    }
    spoken
}

/// What a screen reader hears between two characters of a group.
const SEPARATOR: &str = ", ";

/// The word a screen reader says for `character`, or `None` for a character
/// that is read as it is.
const fn spoken_name(character: char) -> Option<&'static str> {
    Some(match character {
        '0' => "zero",
        '1' => "one",
        '2' => "two",
        '3' => "three",
        '4' => "four",
        '5' => "five",
        '6' => "six",
        '7' => "seven",
        '8' => "eight",
        '9' => "nine",
        'o' | 'O' => "letter o",
        'l' | 'L' => "letter l",
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
