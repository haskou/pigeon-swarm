// SPDX-License-Identifier: AGPL-3.0-only
//! A message that cannot be shown in the language asked for is shown in
//! English; one that English lacks stops the start.

use super::planted::{ENGLISH, FILES};
use crate::text::arguments::{Counted, Named, NoArgs};
use crate::text::catalogue::{Bundle, Catalogue, StartError, bundle, render};
use crate::text::key::{Key, KeyInfo};
use crate::text::pieces::Piece;
use crate::text::{Language, Texts, load};

fn english() -> Bundle {
    bundle("en", &[ENGLISH]).unwrap_or_else(|error| panic!("{error}"))
}

/// Pieces of `key` from a second language made of `source`, falling back to
/// the planted English.
fn pieces_from(source: &'static str, count: u64) -> Vec<Piece> {
    let second = bundle("xx", &[source]).unwrap_or_else(|error| panic!("{error}"));
    render(Some(&second), &english(), FILES, &Counted { count })
}

#[test]
fn a_message_the_language_lacks_is_shown_in_english() {
    assert_eq!(
        pieces_from("planted-name-first = x", 2),
        [Piece::Words("2 files".to_owned())]
    );
}

#[test]
fn a_message_that_uses_a_value_it_was_not_given_is_shown_in_english() {
    assert_eq!(
        pieces_from("planted-files = { $total } archivos", 2),
        [Piece::Words("2 files".to_owned())]
    );
}

#[test]
fn a_message_that_holds_a_place_the_shape_lacks_is_shown_in_english() {
    assert_eq!(
        pieces_from("planted-files = a\u{FDD0}b", 2),
        [Piece::Words("2 files".to_owned())]
    );
}

#[test]
fn a_message_that_works_in_the_language_is_shown_in_it() {
    // The positive twin of the three above.
    assert_eq!(
        pieces_from("planted-files = { $count } archivos", 2),
        [Piece::Words("2 archivos".to_owned())]
    );
}

#[test]
fn a_language_with_no_messages_of_its_own_is_shown_in_english() {
    let said = render(None, &english(), FILES, &Counted { count: 1 });
    assert_eq!(said, [Piece::Words("One file".to_owned())]);
}

#[test]
fn a_message_that_english_lacks_too_shows_its_id_and_does_not_panic() {
    let missing: Key<NoArgs> = Key::new("planted-nowhere");
    assert_eq!(
        render(None, &english(), missing, &NoArgs),
        [Piece::Words("planted-nowhere".to_owned())]
    );
}

#[test]
fn english_that_lacks_a_key_is_a_start_error_and_no_catalogue() {
    let error = Catalogue::build(&[KeyInfo::of::<Named>("planted-nowhere")]).err();
    assert_eq!(
        error,
        Some(StartError::MissingEnglish {
            id: "planted-nowhere"
        })
    );
    assert_eq!(
        error.map(|error| error.to_string()),
        Some("the message planted-nowhere has no English text".to_owned())
    );
}

#[test]
fn a_file_that_does_not_parse_is_a_start_error() {
    let broken = bundle("en", &["planted-files = { $count"]).err();
    assert_eq!(broken, Some(StartError::Parse { tag: "en" }));
}

#[test]
fn two_files_with_the_same_message_are_a_start_error() {
    let twice = bundle("en", &["a = 1", "a = 2"]).err();
    assert_eq!(twice, Some(StartError::Duplicate { tag: "en" }));
}

#[test]
fn a_tag_that_is_not_a_language_is_a_start_error() {
    let bad = bundle("not a tag", &[]).err();
    assert_eq!(bad, Some(StartError::Tag { tag: "not a tag" }));
}

#[test]
fn the_shipped_messages_load_and_show_their_english() {
    let catalogue = std::rc::Rc::new(load().unwrap_or_else(|error| panic!("{error}")));
    let texts = Texts::new(catalogue, Language::English);
    assert_eq!(texts.language(), Language::English);
    assert_eq!(
        texts.plain(crate::text::common::words::BACK),
        "Back".to_owned()
    );
}
