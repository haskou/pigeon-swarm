// SPDX-License-Identifier: AGPL-3.0-only
//! The spoken words of a seed and of an account number: fifteen closed words,
//! the name of the check letter and sixteen labels, formatted from one language
//! with no seed in the process.

use crate::port::first_run::seed::spell_group;
use crate::test_probes::english;
use crate::text::spoken::{GROUPS, SpokenWords};
use crate::text::{Language, Texts, probe};

/// The words of `language`, from the messages of the client.
fn words_of(language: Language) -> SpokenWords {
    SpokenWords::of(&english().in_language(language))
}

#[test]
fn the_fifteen_words_of_every_shipped_language_are_there_and_all_different() {
    for language in Language::ALL {
        let words = words_of(*language);
        assert_eq!(words.language(), *language, "{language:?}");
        let closed = words.closed_words();
        assert_eq!(closed.len(), 15, "{language:?}");
        assert!(closed.iter().all(|word| !word.is_empty()), "{language:?}");
        let different: std::collections::BTreeSet<_> = closed.iter().collect();
        assert_eq!(different.len(), 15, "{language:?}: {closed:?}");
    }
}

#[test]
fn the_sixteen_labels_of_every_shipped_language_are_there_and_all_different() {
    for language in Language::ALL {
        let words = words_of(*language);
        let labels: Vec<&str> = (1..=GROUPS)
            .map(|number| words.group_label(number))
            .collect();
        assert!(labels.iter().all(|label| !label.is_empty()), "{language:?}");
        let different: std::collections::BTreeSet<_> = labels.iter().collect();
        assert_eq!(different.len(), 16, "{language:?}: {labels:?}");
    }
}

#[test]
fn the_check_letter_has_a_name_in_every_shipped_language() {
    assert_eq!(words_of(Language::ENGLISH).check_letter(), "check letter");
    assert_eq!(
        words_of(Language::SPANISH).check_letter(),
        "letra de control"
    );
    for language in Language::ALL {
        let words = words_of(*language);
        assert!(!words.check_letter().is_empty(), "{language:?}");
        // It is told apart from every word a character is read as.
        assert!(
            !words.closed_words().contains(&words.check_letter()),
            "{language:?}"
        );
    }
}

#[test]
fn the_english_labels_are_group_one_to_group_sixteen() {
    let words = words_of(Language::ENGLISH);
    for number in 1..=GROUPS {
        assert_eq!(words.group_label(number), format!("Group {number}"));
    }
}

#[test]
fn the_table_exists_with_no_seed_and_no_sheet_in_the_process() {
    // Everything the table needs is the messages of the client: it is made
    // here with no sheet, no group and no backend in sight.
    let table = SpokenWords::of(&english());
    assert_eq!(table.closed_words().len(), 15);
    assert_eq!(table, SpokenWords::of(&english()));
}

#[test]
fn english_is_spoken_byte_for_byte_as_before_for_all_36_characters() {
    let table = SpokenWords::of(&english());
    let digits = [
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    ];
    for character in ('0'..='9').chain('a'..='z') {
        let expected = match character {
            'o' => "letter o".to_owned(),
            'l' => "letter l".to_owned(),
            digit if digit.is_ascii_digit() => digits
                [usize::try_from(digit.to_digit(10).unwrap_or_default()).unwrap_or(0)]
            .to_owned(),
            other => other.to_string(),
        };
        assert_eq!(*spell_group(&character.to_string(), &table), expected);
    }
}

#[test]
fn a_spelled_group_is_written_in_one_exact_buffer_with_the_longest_words() {
    // The words of the test language are long and written with characters of
    // more than one byte, so a buffer sized by characters would be too small.
    let table = SpokenWords::of(&probe::texts());
    for group in ["3my6", "0o1l", "lmsc", "9P2K", "oooo", "0123"] {
        let spelled = spell_group(group, &table);
        assert_eq!(spelled.capacity(), spelled.len(), "{group}");
        assert!(spelled.len() > group.len() * 6, "{group}");
    }
}

#[test]
fn a_table_is_all_of_one_language() {
    let probe = SpokenWords::of(&probe::texts());
    let page = Texts::new(probe::catalogue(), Language::PROBE);
    assert_eq!(probe.language(), page.language());
    let english = SpokenWords::of(&english());
    assert!(
        probe
            .closed_words()
            .iter()
            .zip(english.closed_words())
            .all(|(own, theirs)| *own != theirs)
    );
}

#[test]
fn the_forms_of_all_36_characters_of_every_shipped_language_are_pairwise_different() {
    for language in Language::ALL {
        let words = words_of(*language);
        let forms: std::collections::BTreeSet<String> = ('0'..='9')
            .chain('a'..='z')
            .map(|character| spell_group(&character.to_string(), &words).to_string())
            .collect();
        assert_eq!(forms.len(), 36, "{language:?}: {forms:?}");
    }
}

#[test]
fn english_reads_y_b_and_v_as_they_are_with_the_case_they_have() {
    let words = words_of(Language::ENGLISH);
    for letter in ['y', 'b', 'v', 'Y', 'B', 'V'] {
        assert_eq!(words.word(letter), None, "{letter}");
        assert_eq!(
            *spell_group(&letter.to_string(), &words),
            letter.to_string()
        );
    }
}
