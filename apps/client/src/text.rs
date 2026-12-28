// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the client, by typed key, in the language of the person.
//!
//! The messages are Project Fluent files in `messages/`, compiled into the
//! program ([`Language::files`]); ADR 0037 records the choice and the rules.
//! This module is plain Rust and the only one that names the message format
//! library.
//!
//! - A message is a [`Key`] constant typed by the values it takes
//!   ([`arguments`]); an unknown key, or a call with a wrong value, does not
//!   compile. A test compares the files with the keys, both ways.
//! - A text from another person is never a value. A message has a place for it
//!   ([`Slot`]), the sentence is cut at the place, and the screen draws the
//!   name there ([`pieces`]).
//! - A text a component draws is a [`Message`] the layer formatted or a
//!   [`UserText`] a person wrote ([`shown`]); no other type is a text prop.
//! - [`Texts`] is what a screen holds: the catalogue and the language. Models
//!   return keys and values; the screen formats them when it draws.

use std::rc::Rc;

pub mod arguments;
pub mod attribute;
mod catalogue;
pub mod common;
pub mod copied;
pub mod cut;
pub mod first_run;
pub mod history;
pub mod key;
mod language;
#[cfg(test)]
pub(crate) mod leftovers;
pub mod look;
pub mod names;
pub mod node_account;
pub mod notices;
pub mod password;
pub mod pieces;
#[cfg(test)]
pub(crate) mod probe;
pub mod profile;
pub mod removed;
pub mod requests;
pub mod security;
pub mod shell;
pub mod shown;
pub mod signin_nodes;
pub mod spoken;
pub mod start;
pub mod username;

#[cfg(test)]
mod check;
#[cfg(test)]
mod tests;

pub use arguments::{Arguments, Groups, Named, NoArgs, Places, Plain, Slot};
pub use catalogue::{Catalogue, StartError};
pub use key::{Key, KeyInfo};
pub use language::Language;
pub use pieces::{Part, Piece};
pub use shown::{Message, UserText};

/// Every key of the client, with the values each takes.
pub fn all_keys() -> impl Iterator<Item = &'static KeyInfo> {
    common::GROUPS
        .iter()
        .chain(first_run::GROUPS)
        .chain(shell::GROUPS)
        .chain(history::GROUPS)
        .chain(profile::GROUPS)
        .chain(start::GROUPS)
        .chain(username::GROUPS)
        .chain(notices::GROUPS)
        .chain(removed::GROUPS)
        .chain(requests::GROUPS)
        .chain(security::GROUPS)
        .chain(password::GROUPS)
        .chain(signin_nodes::GROUPS)
        .chain(node_account::GROUPS)
        .flat_map(|group| group.iter())
}

/// Parses the messages of every shipped language.
///
/// # Errors
/// [`StartError`] when a message file does not parse or a key has no English
/// message.
pub fn load() -> Result<Catalogue, StartError> {
    let keys: Vec<KeyInfo> = all_keys().copied().collect();
    Catalogue::build(&keys)
}

/// The words of the client in one language.
#[derive(Clone)]
pub struct Texts {
    catalogue: Rc<Catalogue>,
    language: Language,
}

impl Texts {
    /// The words of `catalogue` in `language`.
    #[must_use]
    pub const fn new(catalogue: Rc<Catalogue>, language: Language) -> Self {
        Self {
            catalogue,
            language,
        }
    }

    /// The language of these words.
    #[must_use]
    pub const fn language(&self) -> Language {
        self.language
    }

    /// The same catalogue read in `language`.
    #[must_use]
    pub fn in_language(&self, language: Language) -> Self {
        Self::new(Rc::clone(&self.catalogue), language)
    }

    /// The text of a message that takes no value, in this language only: `None`
    /// when this language has no message that formats, where [`Texts::plain`]
    /// would show the English one.
    #[must_use]
    pub fn strict(&self, key: Key<NoArgs>) -> Option<Message> {
        self.strict_words(key, &NoArgs)
    }

    /// As [`Texts::strict`], for a message that takes the values `args`.
    #[must_use]
    pub fn strict_words<A: Plain>(&self, key: Key<A>, args: &A) -> Option<Message> {
        self.catalogue
            .pieces_in(self.language, key, args)
            .map(|pieces| pieces::words_of(&pieces))
    }

    /// The text of a message that takes no value.
    #[must_use]
    pub fn plain(&self, key: Key<NoArgs>) -> Message {
        self.words(key, &NoArgs)
    }

    /// The text of a message with no place for a name.
    #[must_use]
    pub fn words<A: Plain>(&self, key: Key<A>, args: &A) -> Message {
        pieces::words_of(&self.pieces(key, args))
    }

    /// The pieces of a message: its words and the places of its names, in the
    /// order of the language.
    fn pieces<A: Arguments>(&self, key: Key<A>, args: &A) -> Vec<Piece> {
        self.catalogue.pieces(self.language, key, args)
    }

    /// The parts of a message with places for names: its words, and each
    /// name of `names` at the place the message gives it, in the order of the
    /// language. The names are one for each place, by the type of the shape.
    #[must_use]
    pub fn sentence<A: Places>(&self, key: Key<A>, args: &A, names: &A::Names) -> Vec<Part> {
        pieces::place(self.pieces(key, args), names.as_ref())
    }

    /// The value of an attribute made of a message with places for names:
    /// each name in one isolate ([`attribute::attr_sentence`]).
    #[must_use]
    pub fn attribute<A: Places>(&self, key: Key<A>, args: &A, names: &A::Names) -> Message {
        attribute::attr_sentence(&self.sentence(key, args, names))
    }

    /// A message with the place of a list of numbers, such as the groups of a
    /// seed: "3, 7, 12" in every language. It takes numbers and no text.
    #[must_use]
    pub fn listing(&self, key: Key<Groups>, numbers: &[u8]) -> Message {
        let numbers: Vec<String> = numbers.iter().map(u8::to_string).collect();
        let list = [UserText::new(numbers.join(", "))];
        joined(&self.sentence(key, &Groups, &list))
    }

    /// A message with one place, filled with the words of another message of
    /// the client, such as the name of a part that is not built. The filler is
    /// a key, never a text, so a name of another person cannot go there.
    #[must_use]
    pub fn filled(&self, key: Key<Named>, filler: Key<NoArgs>) -> Message {
        let own = [UserText::from(self.plain(filler))];
        joined(&self.sentence(key, &Named, &own))
    }
}

/// The parts of a sentence whose places hold no text from another person, as
/// one message.
fn joined(parts: &[Part]) -> Message {
    let text = parts.iter().map(|part| match part {
        Part::Words(text) => text.as_str(),
        Part::Name(text) => text.as_str(),
    });
    Message::new(text.collect())
}
