// SPDX-License-Identifier: AGPL-3.0-only
//! What a name from another person, or a path, may hold when the client draws it.
//!
//! The profile rules let direction controls and invisible characters through.
//! Four functions say what the client does with them: [`plain_name`] makes the
//! Five functions say what the client does with them: [`plain_name`] makes the
//! text it draws, [`cut_name`] keeps the name of a stranger short,
//! [`plain_path`] makes a path ready for it, [`first_visible`] finds the first
//! character a reader sees, and [`is_direction_control`] names the characters
//! that turn the text around. A name with no visible character is no name: the
//! backend shows the username or the hex of the account instead, and the avatar
//! shows `#`.

use std::path::Path;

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

/// The most characters the name of a stranger is drawn with.
pub const STRANGER_NAME_CHARACTERS: usize = 32;

/// `text` as the name of a stranger is drawn: [`plain_name`], and at most
/// [`STRANGER_NAME_CHARACTERS`] characters. A longer one ends in "…", with no
/// space and no punctuation before it.
#[must_use]
pub fn cut_name(text: &str) -> String {
    let plain = plain_name(text);
    if plain.chars().count() <= STRANGER_NAME_CHARACTERS {
        return plain;
    }
    let kept: String = plain.chars().take(STRANGER_NAME_CHARACTERS - 1).collect();
    let end = kept.trim_end_matches([' ', '.', ',', ';', ':', '!', '?', '…']);
    format!("{end}…")
}

/// The first character of `name` that a reader sees: not white space, not a
/// control character, not a direction control, not a zero width character
/// (U+200B to U+200D, the word joiner U+2060 and the byte order mark U+FEFF).
/// `None` when the name has none.
#[must_use]
pub fn first_visible(name: &str) -> Option<char> {
    name.chars().find(|character| {
        !character.is_whitespace()
            && !character.is_control()
            && !is_direction_control(*character)
            && !matches!(character, '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}')
    })
}
