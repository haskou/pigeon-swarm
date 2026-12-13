// SPDX-License-Identifier: AGPL-3.0-only
//! A formatted sentence as pieces of the program's words and places for names.
//!
//! A name from another person never goes to the message format. The format
//! gets one noncharacter for each place ([`Slot::marker`]), and the sentence it
//! returns is cut at those characters before any name is there. What a name
//! holds, even a marker or the syntax of a message, is therefore never parsed
//! and never scanned: it is drawn where its [`Piece::Name`] stands.
//! The order of the pieces is the order of the language.

use super::arguments::Slot;

/// One part of a formatted sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Words of the program, drawn as a text node.
    Words(String),
    /// The place of a name; the screen draws the name of this place.
    Name(Slot),
}

/// The pieces of `sentence`, cut at the markers of the first `places` places.
/// A marker of a place the shape does not have makes the sentence unusable:
/// `None`. Empty pieces are not kept.
#[must_use]
pub fn cut(sentence: &str, places: usize) -> Option<Vec<Piece>> {
    let mut pieces = Vec::new();
    let mut words = String::new();
    for character in sentence.chars() {
        if Slot::is_marker(character) {
            let slot = Slot::of_marker(character, places)?;
            if !words.is_empty() {
                pieces.push(Piece::Words(std::mem::take(&mut words)));
            }
            pieces.push(Piece::Name(slot));
        } else {
            words.push(character);
        }
    }
    if !words.is_empty() {
        pieces.push(Piece::Words(words));
    }
    Some(pieces)
}

/// The words of `pieces` as one text, for a sentence that holds no place.
/// A place, if there is one, adds nothing.
#[must_use]
pub fn words_of(pieces: &[Piece]) -> String {
    pieces
        .iter()
        .filter_map(|piece| match piece {
            Piece::Words(words) => Some(words.as_str()),
            Piece::Name(_) => None,
        })
        .collect()
}

/// One part of a sentence with its names in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Words of the program, drawn as a text node.
    Words(String),
    /// A name from another person, as it came. The screen isolates it.
    Name(String),
}

/// The parts of a sentence: the words of `pieces`, and at each place its name
/// of `names`, put there after the cut so that it is never scanned. A place
/// with no name in `names` cannot occur for a shape of
/// [`Places`](super::arguments::Places), whose names are an array of the
/// length of its places; it shows nothing.
#[must_use]
pub fn place(pieces: Vec<Piece>, names: &[String]) -> Vec<Part> {
    pieces
        .into_iter()
        .map(|piece| match piece {
            Piece::Words(words) => Part::Words(words),
            Piece::Name(slot) => Part::Name(names.get(slot.index()).cloned().unwrap_or_default()),
        })
        .collect()
}

/// The sentence as one text with every name as it is, with no isolation. Only
/// for names the program wrote itself: a text from another person is drawn by
/// the screen with its own isolation.
#[must_use]
pub fn join_own(parts: &[Part]) -> String {
    parts
        .iter()
        .map(|part| match part {
            Part::Words(text) | Part::Name(text) => text.as_str(),
        })
        .collect()
}
