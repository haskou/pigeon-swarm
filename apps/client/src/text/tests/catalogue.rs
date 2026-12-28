// SPDX-License-Identifier: AGPL-3.0-only
//! The shipped messages as the screens get them: the literal English text,
//! with no isolation marks of the format library in it.

use std::rc::Rc;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource};

use crate::text::arguments::{Amount, Figured, Limits, Memory, Numbered, Percent, Position};
use crate::text::catalogue::Catalogue;
use crate::text::{Language, Texts, all_keys, common, first_run, history, load};

fn english() -> Texts {
    let catalogue = load().unwrap_or_else(|error| panic!("{error}"));
    Texts::new(Rc::new(catalogue), Language::ENGLISH)
}

#[test]
fn a_message_with_a_number_is_its_plain_literal() {
    let texts = english();
    assert_eq!(
        texts.words(first_run::check::BODY, &Numbered { number: 7 }),
        "Type group 7 of the seed you wrote down. The seed is not shown again."
    );
    assert_eq!(
        texts.words(first_run::check::LABEL, &Numbered { number: 16 }),
        "Group 16"
    );
    assert_eq!(
        texts.words(first_run::steps::STEP, &Position { step: 3, total: 5 }),
        "Step 3 of 5"
    );
}

#[test]
fn a_bundle_with_isolation_on_puts_marks_around_the_number() {
    // The control of the test above: the library's default isolates a value
    // in marks that the shipped messages must not have.
    let mut bundle = FluentBundle::new_concurrent(vec!["en".parse().unwrap_or_default()]);
    let source = "group = Group { $number }".to_owned();
    bundle
        .add_resource(FluentResource::try_new(source).unwrap_or_else(|_| panic!("parses")))
        .unwrap_or_else(|_| panic!("adds"));
    let mut args = FluentArgs::new();
    args.set("number", 7);
    let pattern = bundle
        .get_message("group")
        .and_then(|message| message.value())
        .unwrap_or_else(|| panic!("has a value"));
    let said = bundle.format_pattern(pattern, Some(&args), &mut Vec::new());
    assert_eq!(said, "Group \u{2068}7\u{2069}");
}

#[test]
fn an_amount_of_memory_is_read_in_megabytes_below_a_gigabyte_and_in_gigabytes_above() {
    let texts = english();
    let said = |needed: u64, available: u64| {
        texts.words(
            first_run::unlock::MEMORY_SHORT,
            &Memory {
                needed: Amount::of_bytes(needed),
                available: Amount::of_bytes(available),
            },
        )
    };
    assert_eq!(
        said(1_500_000_000, 250_000_000),
        "Checking your password needs about 1.5 GB of free memory and about 250 MB is free now. Close some apps and retry."
    );
    assert_eq!(
        said(900_000_000, 2_000_000_000),
        "Checking your password needs about 900 MB of free memory and about 2.0 GB is free now. Close some apps and retry."
    );
}

#[test]
fn the_words_of_the_shared_components_are_the_english_ones() {
    let texts = english();
    assert_eq!(texts.plain(common::controls::SHOW), "Show");
    assert_eq!(texts.plain(common::controls::HIDE), "Hide");
    assert_eq!(texts.plain(common::controls::CLOSE), "Close");
    assert_eq!(texts.plain(common::marker::NOT_BUILT), "Not built yet");
}

#[test]
fn an_empty_title_is_empty() {
    assert_eq!(english().plain(first_run::unlock::LOST_NOTICE_TITLE), "");
}

/// The history texts read in Spanish: the shipped Spanish file of the history, over the English
/// catalogue.
fn spanish_history() -> Texts {
    let keys: Vec<_> = all_keys().copied().collect();
    let spanish = Language::new("es", &[include_str!("../../../messages/es/history.ftl")]);
    let catalogue = Catalogue::with_language(
        &keys,
        spanish,
        include_str!("../../../messages/es/history.ftl"),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    Texts::new(Rc::new(catalogue), spanish)
}

#[test]
fn a_figure_is_written_with_the_grouping_of_english() {
    let texts = english();
    assert_eq!(
        texts.words(history::keep::CONFIRM_TITLE, &Figured { count: 1_000 }),
        "Keep only the newest 1,000 messages of each chat?"
    );
    assert_eq!(
        texts.words(
            history::keep::HELP,
            &Limits {
                min: 100,
                max: 100_000
            }
        ),
        "From 100 to 100,000. A chat with fewer messages is not changed."
    );
    assert_eq!(
        texts.words(history::keep::SPACE_USED, &Percent { percent: 97 }),
        "97% used"
    );
}

#[test]
fn a_figure_is_written_with_the_grouping_of_spanish() {
    let texts = spanish_history();
    assert_eq!(
        texts.words(history::keep::CONFIRM_TITLE, &Figured { count: 1_000 }),
        "¿Conservar solo los 1.000 mensajes más recientes de cada chat?"
    );
    assert_eq!(
        texts.words(
            history::keep::RANGE,
            &Limits {
                min: 100,
                max: 100_000
            }
        ),
        "Escribe un número entero de 100 a 100.000."
    );
    assert_eq!(
        texts.words(history::keep::SPACE_USED, &Percent { percent: 7 }),
        "7 % usado"
    );
}
