// SPDX-License-Identifier: AGPL-3.0-only
//! The keys, shapes and message files the tests plant.

use crate::text::arguments::{Arguments, Counted, Declared, Kind, Named, Slot, Value};
use crate::text::catalogue::{bundle, render};
use crate::text::key::{Key, KeyInfo};
use crate::text::pieces::{Piece, words_of};

/// A message with plural forms.
pub(super) const FILES: Key<Counted> = Key::new("planted-files");
/// A sentence with a name at its start.
pub(super) const NAME_FIRST: Key<Named> = Key::new("planted-name-first");
/// A sentence with a name in the middle.
pub(super) const NAME_MIDDLE: Key<Named> = Key::new("planted-name-middle");
/// A sentence with a name at its end.
pub(super) const NAME_LAST: Key<Named> = Key::new("planted-name-last");
/// A name inside the variants of a plural.
pub(super) const SENT: Key<CountedNamed> = Key::new("planted-sent");
/// A sentence with two names.
pub(super) const PAIR: Key<Pair> = Key::new("planted-pair");

/// A message that counts and holds the place of one name.
#[derive(Debug, Clone, Copy)]
pub(super) struct CountedNamed {
    /// How many.
    pub(super) count: u64,
}

impl Arguments for CountedNamed {
    const DECLARED: &'static [Declared] = &[
        Declared::new("count", Kind::Count),
        Declared::new("name", Kind::Slot),
    ];

    fn values(&self) -> Vec<Value> {
        vec![Value::Count(self.count), Value::Slot(Slot::FIRST)]
    }
}

impl crate::text::arguments::Places for CountedNamed {
    type Names = [crate::text::UserText; 1];
}

/// Two places for names.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pair;

impl Arguments for Pair {
    const DECLARED: &'static [Declared] = &[
        Declared::new("first", Kind::Slot),
        Declared::new("second", Kind::Slot),
    ];

    fn values(&self) -> Vec<Value> {
        vec![Value::Slot(Slot::FIRST), Value::Slot(Slot::SECOND)]
    }
}

impl crate::text::arguments::Places for Pair {
    type Names = [crate::text::UserText; 2];
}

/// A shape with two places whose names are one too few: the length test must
/// refuse it.
#[derive(Debug, Clone, Copy)]
pub(super) struct ShortPair;

impl Arguments for ShortPair {
    const DECLARED: &'static [Declared] = Pair::DECLARED;

    fn values(&self) -> Vec<Value> {
        Pair.values()
    }
}

impl crate::text::arguments::Places for ShortPair {
    type Names = [crate::text::UserText; 1];
}

/// Every planted key.
pub(super) fn keys() -> Vec<KeyInfo> {
    vec![
        KeyInfo::of::<Counted>(FILES.id()),
        KeyInfo::of::<Named>(NAME_FIRST.id()),
        KeyInfo::of::<Named>(NAME_MIDDLE.id()),
        KeyInfo::of::<Named>(NAME_LAST.id()),
        KeyInfo::of::<CountedNamed>(SENT.id()),
        KeyInfo::of::<Pair>(PAIR.id()),
    ]
}

/// The planted English messages, with the plural forms of English.
pub(super) const ENGLISH: &str = "
planted-files =
    { $count ->
        [0] No files
        [one] One file
       *[other] { $count } files
    }
planted-name-first = { $name } joined the group.
planted-name-middle = Ask { $name } to confirm.
planted-name-last = A message from { $name }
planted-sent =
    { $count ->
        [one] { $name } sent one file
       *[other] { $name } sent { $count } files
    }
planted-pair = { $first } wrote to { $second }
";

/// The same messages in a language that puts the two names the other way
/// round.
pub(super) const REVERSED: &str = "
planted-files = { $count } archivos
planted-name-first = { $name } se unió.
planted-name-middle = Pide a { $name } que confirme.
planted-name-last = Un mensaje de { $name }
planted-sent = { $name } envió { $count } archivos
planted-pair = { $second } recibió una nota de { $first }
";

/// The pieces of `key` formatted from the messages `source`, with no
/// fallback.
pub(super) fn pieces_of<A: Arguments>(source: &'static str, key: Key<A>, args: &A) -> Vec<Piece> {
    let english = bundle("en", &[ENGLISH]).unwrap_or_else(|error| panic!("{error}"));
    let planted = bundle("en", &[source]).unwrap_or_else(|error| panic!("{error}"));
    render(Some(&planted), &english, key, args)
}

/// The text of a message with no place for a name.
pub(super) fn text_of<A: Arguments>(source: &'static str, key: Key<A>, args: &A) -> String {
    words_of(&pieces_of(source, key, args)).to_string()
}
