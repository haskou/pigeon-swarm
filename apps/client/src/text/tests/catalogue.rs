// SPDX-License-Identifier: AGPL-3.0-only
//! The shipped messages as the screens get them: the literal English text,
//! with no isolation marks of the format library in it.

use std::rc::Rc;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource};

use crate::text::arguments::{Amount, Memory, Numbered, Position};
use crate::text::{Language, Texts, common, first_run, load};

fn english() -> Texts {
    let catalogue = load().unwrap_or_else(|error| panic!("{error}"));
    Texts::new(Rc::new(catalogue), Language::English)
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
        "Unlocking needs about 1.5 GB of free memory and about 250 MB is free now. Close some apps and retry."
    );
    assert_eq!(
        said(900_000_000, 2_000_000_000),
        "Unlocking needs about 900 MB of free memory and about 2.0 GB is free now. Close some apps and retry."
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
