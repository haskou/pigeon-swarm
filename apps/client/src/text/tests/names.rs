// SPDX-License-Identifier: AGPL-3.0-only
//! A name has a place in a sentence, and the sentence is cut there before any
//! name exists. Word order is the message's.

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource};

use super::planted::{
    CountedNamed, ENGLISH, NAME_FIRST, NAME_LAST, NAME_MIDDLE, PAIR, Pair, REVERSED, SENT,
    pieces_of,
};
use crate::text::arguments::{Named, Slot};
use crate::text::pieces::{Piece, cut};

fn words(text: &str) -> Piece {
    Piece::Words(text.to_owned())
}

const FIRST: Piece = Piece::Name(Slot::FIRST);

#[test]
fn a_name_at_the_start_of_a_sentence_is_the_first_piece() {
    assert_eq!(
        pieces_of(ENGLISH, NAME_FIRST, &Named),
        [FIRST, words(" joined the group.")]
    );
}

#[test]
fn a_name_in_the_middle_of_a_sentence_has_words_on_both_sides() {
    assert_eq!(
        pieces_of(ENGLISH, NAME_MIDDLE, &Named),
        [words("Ask "), FIRST, words(" to confirm.")]
    );
}

#[test]
fn a_name_at_the_end_of_a_sentence_is_the_last_piece() {
    assert_eq!(
        pieces_of(ENGLISH, NAME_LAST, &Named),
        [words("A message from "), FIRST]
    );
}

#[test]
fn a_name_inside_a_plural_form_keeps_its_place_in_every_form() {
    assert_eq!(
        pieces_of(ENGLISH, SENT, &CountedNamed { count: 1 }),
        [FIRST, words(" sent one file")]
    );
    assert_eq!(
        pieces_of(ENGLISH, SENT, &CountedNamed { count: 2 }),
        [FIRST, words(" sent 2 files")]
    );
}

#[test]
fn two_places_come_out_in_the_order_of_the_language() {
    let second = Piece::Name(Slot::SECOND);
    assert_eq!(
        pieces_of(ENGLISH, PAIR, &Pair),
        [FIRST, words(" wrote to "), second.clone()]
    );
    assert_eq!(
        pieces_of(REVERSED, PAIR, &Pair),
        [second, words(" recibió una nota de "), FIRST]
    );
}

#[test]
fn a_sentence_with_a_place_the_shape_does_not_have_is_not_cut() {
    assert_eq!(cut("a\u{FDD1}b", 1), None);
    assert_eq!(cut("a\u{FDD1}b", 2).map(|pieces| pieces.len()), Some(3));
}

#[test]
fn a_sentence_that_starts_and_ends_with_a_place_has_no_empty_words() {
    assert_eq!(cut("\u{FDD0}", 1), Some(vec![FIRST]));
    assert_eq!(cut("", 1), Some(vec![]));
}

/// The formatter the layer must never be: the name goes in as a value and the
/// sentence is cut afterwards.
fn name_first_then_cut(name: &str) -> Option<Vec<Piece>> {
    let language = "en".parse().ok()?;
    let mut bundle = FluentBundle::new_concurrent(vec![language]);
    bundle.set_use_isolating(false);
    bundle
        .add_resource(FluentResource::try_new(ENGLISH.to_owned()).ok()?)
        .ok()?;
    let mut args = FluentArgs::new();
    args.set("name", name.to_owned());
    let pattern = bundle.get_message(NAME_MIDDLE.id())?.value()?;
    let mut errors = Vec::new();
    let sentence = bundle.format_pattern(pattern, Some(&args), &mut errors);
    cut(&sentence, 1)
}

#[test]
fn a_formatter_that_puts_the_name_in_first_is_fooled_by_a_place_in_the_name() {
    // The control of the tests above: with the name in the sentence before the
    // cut, a name is a part of the words, so a name that holds the marker
    // becomes a place the screen would fill, and one that holds the marker of
    // another place makes the sentence unusable.
    assert_eq!(
        name_first_then_cut("Ada").map(|pieces| pieces.len()),
        Some(1)
    );
    assert_eq!(
        name_first_then_cut("\u{FDD0}").map(|pieces| pieces.len()),
        Some(3)
    );
    assert_eq!(name_first_then_cut("\u{FDD1}"), None);
}

#[test]
fn a_debug_print_of_a_text_of_a_person_shows_its_length_and_not_the_text() {
    use crate::text::UserText;
    use crate::text::pieces::Part;

    let planted = "Ada Lovelace: meet me at the old pier at nine";
    let text = UserText::new(planted.to_owned());
    let printed = format!("{text:?}");
    assert_eq!(printed, format!("UserText {{ len: {} }}", planted.len()));
    // Every route to the text through a derived print goes through it.
    let part = Part::Name(text.clone());
    assert!(!format!("{part:?}").contains("Ada"));
    assert!(!format!("{part:#?}").contains("pier"));
    assert!(!format!("{:?}", Some(text)).contains("nine"));
}
