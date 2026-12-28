// SPDX-License-Identifier: AGPL-3.0-only
//! The seed as the backend hands it to the screen, for one display.
//!
//! A [`SeedSheet`] borrows the text from the account library for the length of
//! one call. It cannot be kept: it has a lifetime, and no `Clone`, `Debug` or
//! `Display`. The screen reads its groups inside that call and builds its node
//! from them.

use zeroize::Zeroizing;

use crate::text::spoken::{SEPARATOR, SpokenWords, spell_group};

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

/// What follows the name of the check letter, before the letter.
const NAME_END: &str = ": ";

#[cfg(test)]
mod tests;
