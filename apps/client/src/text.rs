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
//! - [`Texts`] is what a screen holds: the catalogue and the language. Models
//!   return keys and values; the screen formats them when it draws.

use std::rc::Rc;

pub mod arguments;
mod catalogue;
pub mod common;
pub mod first_run;
pub mod key;
mod language;
pub mod names;
pub mod pieces;

#[cfg(test)]
mod check;
#[cfg(test)]
mod tests;

pub use arguments::{Arguments, NoArgs, Places, Plain, Slot};
pub use catalogue::{Catalogue, StartError};
pub use key::{Key, KeyInfo};
pub use language::Language;
pub use pieces::{Part, Piece};

/// Every key of the client, with the values each takes.
pub fn all_keys() -> impl Iterator<Item = &'static KeyInfo> {
    common::GROUPS
        .iter()
        .chain(first_run::GROUPS)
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

    /// The text of a message that takes no value.
    #[must_use]
    pub fn plain(&self, key: Key<NoArgs>) -> String {
        self.words(key, &NoArgs)
    }

    /// The text of a message with no place for a name.
    #[must_use]
    pub fn words<A: Plain>(&self, key: Key<A>, args: &A) -> String {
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

    /// The text of a message with places for texts the program wrote itself,
    /// such as the name of a part that is not built. Never a text from
    /// another person: the screen isolates those.
    #[must_use]
    pub fn with_own<A: Places>(&self, key: Key<A>, args: &A, own: &A::Names) -> String {
        pieces::join_own(&self.sentence(key, args, own))
    }
}
