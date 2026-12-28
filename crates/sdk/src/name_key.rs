// SPDX-License-Identifier: AGPL-3.0-only
//! Which shown names look equal. A name has a key of a few texts, and two names that a person can
//! take for one another share one; the client marks accounts whose names do, and never takes a key
//! for proof of who somebody is.
//!
//! The steps, in this order: drop what draws nothing ([`draws_nothing`]); read the name whole and
//! without each end part that imitates an account number; fold each reading in two ways; cut. The
//! whole name is always one of the readings, so an end part can only add a text, never take away
//! the one that shows an equal name. The folds come before the cut: "rn" and "m" are cut at one
//! place only once they are one letter.
//!
//! What it does not promise: a name that is only similar has another key ("Ada L." and "Ada", an
//! accent, a sign written at the name as in "Ada:"). A year reads as an account number: "Juan
//! 1990", "Juan 1985" and "Juan" share a text.

use unicode_normalization::{UnicodeNormalization as _, char::is_combining_mark};
use unicode_security::skeleton;

use pigeon_proto::crockford::{self, GROUP_SYMBOLS};

use crate::{
    handle::draws_nothing,
    linking_code::{CHECK_CODE_SYMBOLS, CheckCode},
};

/// The characters of a text for the mark in a list and in the head of a chat: the narrowest row
/// draws 8 wide letters, so two names that differ later can be drawn alike. A mark too many is a
/// quiet line and harms nobody.
const MARK_CHARACTERS: usize = 8;

/// The characters of a text for a warning. A warning at 8 would stand for ever between two people
/// with one first name and teach the user to ignore it; the head of a chat and a dialog draw 16
/// wide letters and more.
const WARNING_CHARACTERS: usize = 16;

/// The groups of a whole account number. Of the longer end parts only the longest is read, so
/// a name has at most 11 readings and 22 texts, whatever its sender wrote.
const NUMBER_GROUPS: usize = CHECK_CODE_SYMBOLS / GROUP_SYMBOLS;

/// The first code point of the Unicode blocks of arrows, symbols and pictures. The dashes, dots,
/// quotes and brackets that part two words stand before it, or look like one that does. A sign
/// from here on can be a part of the name or part it from a number, so it is read both ways.
const FIRST_PICTURE: char = '\u{2190}';

/// The key of a shown name, at the two lengths a front end compares. A name is text of the user or
/// of a contact, so the key has no `Debug`, `Display`, `Clone` or `Serialize`.
pub struct NameKey {
    /// The distinct texts, cut to [`MARK_CHARACTERS`].
    mark: Vec<String>,
    /// The distinct texts, cut to [`WARNING_CHARACTERS`].
    warning: Vec<String>,
}

impl NameKey {
    /// The key of `shown_name`, the name as a front end shows it: the one the user gave, else the
    /// chosen one, else the username, else the short account id.
    ///
    /// `account_numbers` are the numbers of the accounts whose names are compared: an end part
    /// that starts one of them imitates it with no digit too. Keys compare only when they were
    /// made with the same numbers, so when a contact comes or goes, make every key again.
    ///
    /// A shown name is at most 128 bytes, also one the user gave
    /// ([`MAX_DISPLAY_NAME_BYTES`](crate::MAX_DISPLAY_NAME_BYTES)). This function checks no length.
    #[must_use]
    pub fn of(shown_name: &str, account_numbers: &[CheckCode]) -> Self {
        let drawn = drawn_characters(shown_name);
        let texts: Vec<String> = readings(&drawn, account_numbers)
            .into_iter()
            .flat_map(folds)
            .collect();
        Self {
            mark: distinct_starts(&texts, MARK_CHARACTERS),
            warning: distinct_starts(&texts, WARNING_CHARACTERS),
        }
    }

    /// The texts for the quiet mark in a list and in the head of a chat: two names may be drawn
    /// alike there when they share one.
    #[must_use]
    pub fn for_mark(&self) -> &[String] {
        &self.mark
    }

    /// The texts for a warning: two names look equal over a longer part when they share one.
    #[must_use]
    pub fn for_warning(&self) -> &[String] {
        &self.warning
    }

    /// Whether the names of the two keys look alike for a warning: they share a text of
    /// [`NameKey::for_warning`]. Both keys must be made with the same account numbers
    /// ([`NameKey::of`]); with different ones the answer says nothing.
    #[must_use]
    pub fn looks_alike_for_warning(&self, other: &Self) -> bool {
        self.warning.iter().any(|text| other.warning.contains(text))
    }
}

/// What stood before a character of a name, dropped because it draws nothing.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gap {
    /// Nothing.
    None,
    /// Characters that one font draws as a blank and another not at all.
    Unseen,
    /// An ordinary space, or the start of the name.
    Space,
}

/// A character of a name that draws something.
struct Drawn {
    character: char,
    gap: Gap,
}

/// The characters of `name` that draw something, each with the gap before it.
fn drawn_characters(name: &str) -> Vec<Drawn> {
    let mut gap = Gap::Space;
    let mut drawn = Vec::new();
    for character in name.chars() {
        if draws_nothing(character) {
            gap = gap.max(if character == ' ' {
                Gap::Space
            } else {
                Gap::Unseen
            });
        } else {
            drawn.push(Drawn {
                character: plain_letter(character),
                gap,
            });
            gap = Gap::None;
        }
    }
    drawn
}

/// The letter `A` to `Z` that a letter in a dark circle, in a dark square or of a flag shows. NFKC
/// and the skeleton leave these three ranges as they are.
fn plain_letter(character: char) -> char {
    let first = match character {
        '\u{1f150}'..='\u{1f169}' => '\u{1f150}',
        '\u{1f170}'..='\u{1f189}' => '\u{1f170}',
        '\u{1f1e6}'..='\u{1f1ff}' => '\u{1f1e6}',
        _ => return character,
    };
    ('A'..='Z')
        .zip(first..)
        .find_map(|(letter, shown)| (shown == character).then_some(letter))
        .unwrap_or(character)
}

/// A letter or a digit of a name after NFKC, with the place of the character it came from.
struct Symbol {
    place: usize,
    gap: Gap,
    /// The symbol of an account number it looks like, if it looks like one.
    looks: Option<char>,
    /// Whether it is a digit, and no letter that looks like one.
    is_digit: bool,
}

/// The letters and digits of `drawn`. Any other character parts two groups like a space.
fn symbols(drawn: &[Drawn]) -> Vec<Symbol> {
    let mut symbols = Vec::new();
    let mut parted = Gap::None;
    for (place, drawn) in drawn.iter().enumerate() {
        parted = parted.max(drawn.gap);
        for value in std::iter::once(drawn.character).nfkc() {
            if value.is_alphanumeric() {
                symbols.push(Symbol {
                    place,
                    gap: parted,
                    looks: number_symbol(value),
                    is_digit: value.is_ascii_digit(),
                });
                parted = Gap::None;
            } else {
                parted = Gap::Space;
            }
        }
    }
    symbols
}

/// The symbol of an account number that `value` is, in either case, or that it looks like: a
/// letter of another script by its skeleton, and the letters that the alphabet leaves out because
/// they look like a digit.
fn number_symbol(value: char) -> Option<char> {
    if crockford::symbol_value(value).is_some() {
        return Some(value);
    }
    let mut bytes = [0; 4];
    let mut shape = skeleton(value.encode_utf8(&mut bytes)).fuse();
    let (Some(one), None) = (shape.next(), shape.next()) else {
        return None;
    };
    match one.to_ascii_lowercase() {
        'i' | 'l' => Some('1'),
        'o' => Some('0'),
        _ => crockford::symbol_value(one).map(|_| one),
    }
}

/// The names that `drawn` can be read as: the whole one, and the name before each end part that
/// imitates an account number. Of the parts longer than a number only the longest counts.
fn readings<'name>(drawn: &'name [Drawn], numbers: &[CheckCode]) -> Vec<&'name [Drawn]> {
    let symbols = symbols(drawn);
    let groups = symbols
        .rchunks_exact(GROUP_SYMBOLS)
        .take_while(|group| is_group(group))
        .count();
    let mut readings = vec![drawn];
    let mut shortest = Vec::new();
    for count in 1..=groups {
        let Some(part) = symbols.get(symbols.len() - count * GROUP_SYMBOLS..) else {
            break;
        };
        let names = names_before(drawn, part, numbers);
        if names.is_empty() {
            continue;
        }
        if count <= NUMBER_GROUPS {
            readings.extend(&names);
        }
        shortest = names;
    }
    readings.extend(shortest);
    readings
}

/// The two names before `part`, whole groups at the end of `drawn`: the one that keeps the pictures
/// and the signs at its end, and the one that ends at the first gap after its last letter. None
/// when the part imitates no account number, stands inside a word or leaves no name.
fn names_before<'name>(
    drawn: &'name [Drawn],
    part: &[Symbol],
    numbers: &[CheckCode],
) -> Vec<&'name [Drawn]> {
    let Some(first) = part.first().filter(|first| first.gap != Gap::None) else {
        return Vec::new();
    };
    if !imitates_number(part, numbers) {
        return Vec::new();
    }
    let mut names = vec![
        without_separators(drawn, first.place),
        up_to_first_gap(drawn, first.place),
    ];
    names.retain(|name| !name.is_empty());
    names
}

/// The characters of `drawn` before `place`, without the plain signs that part them from the
/// number there: "Ada" of "Ada (K7Q2)", "Ada - K7Q2" and "Ada#K7Q2". A sign with no gap before it
/// and one after it is of the name: the name of "Ada :) K7Q2" is "Ada :)".
fn without_separators(drawn: &[Drawn], place: usize) -> &[Drawn] {
    let mut rest = drawn.get(..place).unwrap_or_default();
    let mut next = drawn.get(place);
    while let Some((last, shorter)) = rest.split_last() {
        let at_the_name = last.gap == Gap::None && next.is_some_and(|next| next.gap != Gap::None);
        if at_the_name || !is_plain_sign(last.character) {
            break;
        }
        (rest, next) = (shorter, Some(last));
    }
    rest
}

/// The characters of `drawn` before `place`, cut by position and not by what they are: up to the
/// first gap after the last letter or digit, so "Ada" of "Ada ★★ K7Q2" and "Ada:" of "Ada: K7Q2".
/// With no gap up to the number all the signs go, and the marks on the letter stay. Empty when no
/// letter stands before the number.
fn up_to_first_gap(drawn: &[Drawn], place: usize) -> &[Drawn] {
    let before = drawn.get(..place).unwrap_or_default();
    let Some(letter) = before.iter().rposition(|drawn| is_letter(drawn.character)) else {
        return &[];
    };
    let signs = drawn.get(letter + 1..=place).unwrap_or_default();
    let kept = signs
        .iter()
        .position(|sign| sign.gap != Gap::None)
        .unwrap_or_else(|| {
            let marks = signs
                .iter()
                .take_while(|sign| is_combining_mark(sign.character));
            marks.count()
        });
    drawn.get(..=letter + kept).unwrap_or_default()
}

/// Whether `character` is a letter or a digit, or holds one after NFKC.
fn is_letter(character: char) -> bool {
    std::iter::once(character).nfkc().any(char::is_alphanumeric)
}

/// Whether `character` is no letter, no digit, no mark on one and no picture, by itself or by what
/// it looks like (a wide bracket, a minus sign).
fn is_plain_sign(character: char) -> bool {
    std::iter::once(character).nfkc().all(|sign| {
        let stands_before = sign < FIRST_PICTURE
            || skeleton(sign.encode_utf8(&mut [0; 4])).all(|look| look < FIRST_PICTURE);
        stands_before && !sign.is_alphanumeric() && !is_combining_mark(sign)
    })
}

/// Whether `group` is four symbols of an account number that no space parts.
fn is_group(group: &[Symbol]) -> bool {
    group.iter().all(|symbol| symbol.looks.is_some())
        && group.iter().skip(1).all(|symbol| symbol.gap != Gap::Space)
}

/// Whether `part`, whole groups, reads as an account number: it has a digit or starts one of
/// `numbers`. A letter that looks like a digit is no digit here: "Will" and "Cool" are names.
fn imitates_number(part: &[Symbol], numbers: &[CheckCode]) -> bool {
    part.iter().any(|symbol| symbol.is_digit)
        || numbers
            .iter()
            .any(|number| number.starts_with(part.iter().filter_map(|symbol| symbol.looks)))
}

/// The two folds of `name`. Case folding after the skeleton joins a capital that looks like the
/// letter of another script with that letter; before it, it joins a capital with its own small
/// letter, whose shape can be another one.
fn folds(name: &[Drawn]) -> [String; 2] {
    // A compatibility form can hold a space of its own, such as that of an accent alone.
    let plain: String = name
        .iter()
        .map(|drawn| drawn.character)
        .nfkc()
        .filter(|one| !draws_nothing(*one))
        .collect();
    [
        folded_look(&plain),
        folded_look(&case_folded(plain.chars())),
    ]
}

/// `plain` folded: names that look alike give one text.
fn folded_look(plain: &str) -> String {
    let looks: String = skeleton(&case_folded(skeleton(plain))).collect();
    // Of the pairs of spec 3.6.3 the skeleton joined 1 with l and 0 with o, and wrote m as rn.
    let folded = looks.replace('i', "l").replace("rn", "m");
    let bare = folded.replace(['.', '_'], "");
    if bare.is_empty() { folded } else { bare }
}

/// `text` in one case. The upper case joins what the lower case alone keeps apart: the two forms
/// of a small sigma, and a sharp s with "ss". The first step gives the capital sharp s its small
/// form, the only one of the two with an upper case of two letters.
fn case_folded(text: impl Iterator<Item = char>) -> String {
    text.flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// The first `most` characters of each of `texts`, each start once.
fn distinct_starts(texts: &[String], most: usize) -> Vec<String> {
    let mut starts: Vec<String> = Vec::new();
    for text in texts {
        let start = text.get(..end_of(text, most)).unwrap_or(text);
        if !starts.iter().any(|known| known == start) {
            starts.push(start.to_owned());
        }
    }
    starts
}

/// The end of the first `most` characters of `text`, in bytes. A combining mark counts with the
/// character it stands on.
fn end_of(text: &str, most: usize) -> usize {
    text.char_indices()
        .filter(|(_, character)| !is_combining_mark(*character))
        .nth(most)
        .map_or(text.len(), |(at, _)| at)
}

#[cfg(test)]
pub(crate) mod tests;
