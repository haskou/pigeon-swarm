// SPDX-License-Identifier: AGPL-3.0-only
//! What the texts of the app say about the form of a recovery seed: 16 groups,
//! typed with the check letters or without them (ADR 0001 section 2.1.2), and
//! never a number of characters for the whole.

use crate::test_probes::english;
use crate::text::Language;
use crate::text::first_run::{existing, restore, seed};

/// The numbers of characters of the two written forms.
const LENGTHS: [&str; 2] = ["64", "80"];

/// How each shipped language says "16 groups", "with the check letters" and
/// "without them".
const FORMS: [(Language, &str, &str, &str); 2] = [
    (Language::ENGLISH, "16 groups", "with", "without"),
    (Language::SPANISH, "16 grupos", "con", "sin"),
];

/// The lines of the message file `file` that name the length of a seed. Its
/// comments are not texts of the app.
fn lengths_in(file: &str) -> Vec<&str> {
    file.lines()
        .filter(|line| !line.starts_with('#'))
        .filter(|line| {
            line.split(|character: char| !character.is_ascii_digit())
                .any(|number| LENGTHS.contains(&number))
        })
        .collect()
}

/// Whether `text` holds `word` as a word of its own.
fn has_word(text: &str, word: &str) -> bool {
    text.split(|character: char| !character.is_alphanumeric())
        .any(|held| held == word)
}

#[test]
fn no_text_of_the_app_gives_a_seed_a_number_of_characters() {
    for &language in Language::ALL {
        assert!(!language.files().is_empty(), "{language:?}");
        for file in language.files() {
            assert_eq!(lengths_in(file), Vec::<&str>::new(), "{language:?}");
        }
    }
}

#[test]
fn the_search_for_a_length_finds_one_in_each_language() {
    // The control of the test above.
    for planted in [
        "a = Use the 64 characters you wrote down.",
        "a = Usa los 64 caracteres que apuntaste.",
        "a = Type all 80 characters.",
    ] {
        assert_eq!(lengths_in(planted), [planted]);
    }
    assert_eq!(
        lengths_in("# 64 characters\na = 16 groups, 640 px"),
        Vec::<&str>::new()
    );
}

#[test]
fn the_texts_about_a_written_seed_say_sixteen_groups_and_that_both_forms_work() {
    assert_eq!(FORMS.map(|(language, ..)| language), *Language::ALL);
    for (language, groups, with, without) in FORMS {
        let texts = english().in_language(language);
        for key in [
            existing::RESTORE_TEXT,
            restore::BODY,
            seed::GATE_POINT_PAPER,
        ] {
            let text = texts.plain(key).to_string();
            assert!(text.contains(groups), "{text}");
            assert!(has_word(&text, with) && has_word(&text, without), "{text}");
        }
        let line = texts.plain(seed::CHECK_LETTERS).to_string();
        assert!(has_word(&line, with) && has_word(&line, without), "{line}");
    }
}
