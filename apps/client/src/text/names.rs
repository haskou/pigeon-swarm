// SPDX-License-Identifier: AGPL-3.0-only
//! What a name from another person, or a path, may hold when the client draws it.
//!
//! The profile rules let direction controls and invisible characters through.
//! Eight functions say what the client does with them: [`plain_name`] makes the
//! text it draws, [`cut_name`] keeps the name of a stranger short,
//! [`cut_line`] makes one short line of a message of a stranger,
//! [`plain_path`] makes a path ready for it, [`whole_path`] gives only a path
//! that is drawn as it is, [`first_visible`] finds the first
//! character a reader sees, [`reads_as_account_number`] finds a name in the form
//! of an account number, and [`is_direction_control`] names the characters that
//! turn the text around. A name with no visible character is no name: the
//! backend shows the username or the account number instead, and the avatar
//! shows `#`.

use std::path::Path;

use pigeon_sdk::draws_nothing;

use super::UserText;

/// Whether `character` changes the direction of the text around it: an
/// embedding, an override, an isolate, a mark or its pop.
#[must_use]
pub const fn is_direction_control(character: char) -> bool {
    matches!(
        character,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// `text` as a name is drawn: every direction control dropped, and U+2028 and
/// U+2029 turned into a space. The zero width joiners stay: they are part of the
/// spelling of some names.
#[must_use]
pub fn plain_name(text: &str) -> String {
    text.chars()
        .filter(|character| !is_direction_control(*character))
        .map(|character| match character {
            '\u{2028}' | '\u{2029}' => ' ',
            other => other,
        })
        .collect()
}

/// `path` as the text of a sentence: every control character (a line break, an
/// escape) becomes U+FFFD, so a folder name cannot break the line or hide in it.
/// The direction controls go when it is drawn, as those of a name do
/// ([`plain_name`]).
#[must_use]
pub fn plain_path(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .map(|character| {
            if character.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

/// `path` as a text that a person can find it by, or `None` for one that would
/// be drawn as another path: it is no valid text, [`plain_path`] or
/// [`plain_name`] changes it, or it has a blank that a page drops or that nobody
/// sees.
#[must_use]
pub fn whole_path(path: &Path) -> Option<UserText> {
    let text = path.to_str()?;
    let drawn = plain_name(&plain_path(path));
    let odd_blank = text.contains("  ")
        || text.chars().any(|one| one != ' ' && draws_nothing(one))
        || path
            .iter()
            .any(|part| part.to_str().is_none_or(|part| part.trim() != part));
    (!odd_blank && drawn == text).then(|| UserText::new(drawn))
}

/// The most characters that a reader sees of the name of a stranger, spaces
/// among them.
pub const STRANGER_NAME_CHARACTERS: usize = 32;

/// `text` as the name of a stranger is drawn: [`plain_name`], and at most
/// [`STRANGER_NAME_CHARACTERS`] characters. A longer one ends in "…", with no
/// space and no punctuation before it. A character that draws nothing and takes
/// no part as a space is not counted, so none can push the name out.
#[must_use]
pub fn cut_name(text: &str) -> String {
    let plain = plain_name(text);
    shortened(&plain, STRANGER_NAME_CHARACTERS).unwrap_or(plain)
}

/// The most characters that a reader sees of the first line of a message
/// request, spaces among them.
pub const FIRST_LINE_CHARACTERS: usize = 44;

/// The most characters of a message that are looked at for its first line, so
/// one that is full of characters that draw nothing makes no long line.
const FIRST_LINE_READ: usize = 400;

/// The start of the message `text` of a stranger on one line: every line break
/// a space, then as [`cut_name`], with at most [`FIRST_LINE_CHARACTERS`]
/// characters. `None` when no character of it draws anything.
#[must_use]
pub fn cut_line(text: &str) -> Option<String> {
    let mut rest = text.trim_start().chars();
    let start: String = rest.by_ref().take(FIRST_LINE_READ).collect();
    let line = plain_name(&start.split_whitespace().collect::<Vec<_>>().join(" "));
    first_visible(&line)?;
    let goes_on = rest.any(|character| !character.is_whitespace());
    Some(
        shortened(&line, FIRST_LINE_CHARACTERS)
            .unwrap_or_else(|| if goes_on { format!("{line}…") } else { line }),
    )
}

/// `plain` cut to `most` characters that a reader sees, "…" among them; `None`
/// when it has no more than that.
fn shortened(plain: &str, most: usize) -> Option<String> {
    let counts = |character: &char| !draws_nothing(*character) || character.is_whitespace();
    if plain.chars().filter(counts).count() <= most {
        return None;
    }
    let mut counted = 0;
    let kept: String = plain
        .chars()
        .take_while(|character| {
            counted += usize::from(counts(character));
            counted < most
        })
        .collect();
    let end = kept.trim_end_matches([' ', '.', ',', ';', ':', '!', '?', '…']);
    Some(format!("{end}…"))
}

/// The first character of `name` that a reader sees, by the rule of the account
/// library ([`draws_nothing`]), so the client and the library judge a blank name
/// alike. `None` when the name has none.
#[must_use]
pub fn first_visible(name: &str) -> Option<char> {
    name.chars().find(|character| !draws_nothing(*character))
}

/// The groups of an account number.
const NUMBER_GROUPS: usize = 4;
/// The characters of one group.
const GROUP_CHARACTERS: usize = 4;

/// What stands before a letter or a digit of a name.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Before {
    /// Nothing that a reader sees.
    Nothing,
    /// A blank that one font draws wide and another thin or not at all: the
    /// place is read both as a space and as nothing.
    MayPart,
    /// The start of the name, an ordinary space or a character that is drawn:
    /// it parts two groups in every font.
    Parts,
}

impl Before {
    /// What `character` does between two letters or digits, or `None` for a
    /// letter or a digit. The Hangul fillers are letters of Unicode and draw
    /// nothing to read, so they are looked at first.
    fn of(character: char) -> Option<Self> {
        match character {
            ' ' => Some(Self::Parts),
            '\u{2800}' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}' => Some(Self::MayPart),
            blank if blank.is_whitespace() => Some(Self::MayPart),
            // The direction controls draw nothing too.
            unseen if draws_nothing(unseen) => Some(Self::Nothing),
            letter if letter.is_alphanumeric() => None,
            _ => Some(Self::Parts),
        }
    }
}

/// Whether `name` holds the form of an account number: four groups in a row,
/// three of four letters or digits and one of four or more, with a digit among
/// the first four of a group. The last group may be longer, because a long name
/// is cut where it is drawn. Every blank but the ordinary space is judged at its
/// own place both as a space and as nothing: the name has the form when some
/// reading of its blanks has it.
#[must_use]
pub fn reads_as_account_number(name: &str) -> bool {
    let mut before = Before::Parts;
    let mut letters: Vec<(Before, char)> = Vec::new();
    for character in name.chars() {
        if let Some(found) = Before::of(character) {
            before = before.max(found);
        } else {
            letters.push((before, character));
            before = Before::Nothing;
        }
    }
    letters
        .windows(NUMBER_GROUPS * GROUP_CHARACTERS)
        .any(|row| {
            let grouped = row.iter().enumerate().all(|(place, (before, _))| {
                if place % GROUP_CHARACTERS == 0 {
                    *before != Before::Nothing
                } else {
                    *before != Before::Parts
                }
            });
            grouped && row.iter().any(|(_, letter)| letter.is_numeric())
        })
}
