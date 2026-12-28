// SPDX-License-Identifier: AGPL-3.0-only
//! The look-alike pairs a key must join, the names it must keep apart, and the places where it is
//! cut. Every pair is checked at both lengths.

use super::*;

/// An account number that starts with a group with no digit: "ABCD 0000 0000 0000".
pub(crate) fn number_that_starts_with_letters() -> CheckCode {
    let mut hash = [0_u8; 32];
    hash[..3].copy_from_slice(&[0x52, 0xd8, 0xd0]);
    let number = CheckCode::of_hash_bytes(&hash);
    assert_eq!(number.to_display_text(), "ABCD 0000 0000 0000");
    number
}

/// Whether two names share a text, for the mark and for a warning.
fn equal(one: &str, other: &str) -> (bool, bool) {
    let share = |one: &[String], other: &[String]| one.iter().any(|text| other.contains(text));
    let (one, other) = (NameKey::of(one, &[]), NameKey::of(other, &[]));
    (
        share(one.for_mark(), other.for_mark()),
        share(one.for_warning(), other.for_warning()),
    )
}

/// The pairs of `table` that do not share a text at both lengths.
fn not_joined<'table>(table: &[(&'table str, &'table str)]) -> Vec<(&'table str, &'table str)> {
    let apart = |pair: &&(&str, &str)| equal(pair.0, pair.1) != (true, true);
    table.iter().filter(apart).copied().collect()
}

/// The pairs of `table` that share a text at one of the lengths.
fn joined<'table>(table: &[(&'table str, &'table str)]) -> Vec<(&'table str, &'table str)> {
    let one_key = |pair: &&(&str, &str)| equal(pair.0, pair.1) != (false, false);
    table.iter().filter(one_key).copied().collect()
}

#[test]
fn letters_that_look_alike_have_one_key() {
    assert_eq!(
        not_joined(&[
            ("Ramirez Lopez Garcia", "Rarnirez Lopez Garcia"),
            ("Bill", "BiII"),
            ("Bill", "Bi11"),
            ("Bill", "Bi||"),
            ("Oslo", "0slo"),
            ("Oslo", "Osl0"),
            ("Ada Lovelace", "ADA LOVELACE"),
            ("Ada_Lovelace", "Ada.Lovelace"),
            ("Strasse", "Straße"),
            ("Strasse", "STRAẞE"),
        ]),
        []
    );
}

#[test]
fn a_ligature_or_another_form_of_a_letter_has_the_key_of_the_letter() {
    assert_eq!(
        not_joined(&[
            ("Sofia", "So\u{fb01}a"),
            ("Ada", "\u{ff21}\u{ff44}\u{ff41}"),
            ("Ada", "\u{1d400}\u{1d41d}\u{1d41a}"),
            ("Ada", "\u{24b6}\u{24d3}\u{24d0}"),
        ]),
        []
    );
}

#[test]
fn letters_in_a_dark_shape_and_of_a_flag_have_the_key_of_the_letter() {
    assert_eq!(
        not_joined(&[
            ("AZ", "\u{1f150}\u{1f169}"),
            ("AZ", "\u{1f170}\u{1f189}"),
            ("AZ", "\u{1f1e6}\u{1f1ff}"),
        ]),
        []
    );
}

#[test]
fn a_character_beside_the_three_ranges_is_no_letter() {
    for beside in [
        '\u{1f14f}',
        '\u{1f16a}',
        '\u{1f16f}',
        '\u{1f18a}',
        '\u{1f1e5}',
        '\u{1f200}',
    ] {
        assert_eq!(plain_letter(beside), beside, "{beside:?}");
    }
}

#[test]
fn small_and_capital_cyrillic_letters_that_look_latin_have_the_latin_key() {
    assert_eq!(
        not_joined(&[
            ("Coca", "\u{421}\u{43e}\u{441}\u{430}"),
            ("coca", "\u{441}\u{43e}\u{441}\u{430}"),
            ("COCA", "\u{421}\u{41e}\u{421}\u{410}"),
            ("Tom", "\u{422}\u{41e}\u{41c}"),
            ("Ada", "\u{410}d\u{430}"),
        ]),
        []
    );
}

/// The skeleton gives many small letters a shape of their own, unlike their capitals.
#[test]
fn a_small_letter_of_another_script_has_the_key_of_its_capital() {
    assert_eq!(
        not_joined(&[
            (
                "\u{41c}\u{430}\u{43c}\u{430}",
                "\u{43c}\u{430}\u{43c}\u{430}"
            ),
            (
                "\u{41a}\u{430}\u{442}\u{44f}",
                "\u{43a}\u{430}\u{442}\u{44f}"
            ),
            (
                "\u{412}\u{43e}\u{432}\u{430}",
                "\u{432}\u{43e}\u{432}\u{430}"
            ),
            (
                "\u{391}\u{3bd}\u{3bd}\u{3b1}",
                "\u{391}\u{39d}\u{39d}\u{391}"
            ),
        ]),
        []
    );
}

#[test]
fn every_letter_has_the_key_of_its_capital() {
    let apart: Vec<char> = ('\0'..=char::MAX)
        .filter(|letter| letter.is_lowercase())
        .filter(|letter| {
            let capital: String = letter.to_uppercase().collect();
            equal(&letter.to_string(), &capital) != (true, true)
        })
        .collect();
    assert!(apart.is_empty(), "{apart:?}");
}

#[test]
fn what_draws_nothing_does_not_change_the_key() {
    assert_eq!(
        not_joined(&[
            ("Ada", "A\u{200b}d\u{2060}a"),
            ("Ada", "\u{202e}Ada\u{fe0f}"),
            ("Ada", "Ad\u{3164}a\u{2800}"),
            ("Ada", "  A d a "),
            ("Ada Lovelace", "Ada\u{a0}\u{a0}Lovelace"),
            // NFKC writes the accent alone as a space and a mark.
            ("Ada\u{301}", "Ada\u{b4}"),
        ]),
        []
    );
}

#[test]
fn the_composed_and_the_decomposed_form_have_one_key() {
    assert_eq!(
        not_joined(&[("Jos\u{e9}", "Jose\u{301}"), ("\u{c5}sa", "A\u{30a}sa")]),
        []
    );
}

#[test]
fn an_end_part_that_imitates_an_account_number_does_not_change_the_key() {
    assert_eq!(
        not_joined(&[
            ("Ada", "Ada K7Q2"),
            ("Ada", "Ada k7q2"),
            ("Ada", "Ada K7Q2 M3N4"),
            ("Ada", "Ada K7Q2 M3N4 P5R6 S8T9"),
            ("Ada", "Ada K7Q2M3N4"),
            ("Ada", "Ada K7Q2-M3N4"),
            ("Ada", "Ada#K7Q2"),
            ("Ada", "Ada (K7Q2)"),
            ("Ada", "Ada \u{b7} K7Q2"),
            ("Ada", "Ada\u{b7}K7Q2"),
            ("Ada", "Ada \u{2014} K7Q2"),
            ("Ada", "Ada\u{200b}K7Q2"),
            ("Ada", "Ada \u{ff2b}\u{ff17}\u{ff31}\u{ff12}"),
            ("Ada", "Ada K\u{200b}7Q2"),
            ("Ada", "Ada BCDF K7Q2"),
            // The letters of the number are Cyrillic, or look like a digit.
            ("Ada", "Ada \u{41a}7Q2"),
            ("Ada", "Ada K7QO"),
            ("Ada", "Ada K7Ql"),
            ("Ada", "Ada\u{ff08}K7Q2\u{ff09}"),
            ("Ada", "Ada \u{2212} K7Q2"),
            ("Ada", "Ada | K7Q2"),
            ("Ada", "Ada\u{3010}K7Q2\u{3011}"),
            ("Ada", "Ada \u{27e6}K7Q2\u{27e7}"),
            ("Ada", "Ada :: K7Q2"),
            ("Ada", "Ada (\u{2605}) K7Q2"),
            ("Ada", "Ada \u{2014} \u{2605} K7Q2"),
            ("Ada", "Ada \u{2190} K7Q2"),
        ]),
        []
    );
}

/// Holds the whole class of what can part a name from a number: every text of one to four of these
/// characters that starts with a gap. A sign written at the name is of the name.
#[test]
fn whatever_parts_the_name_from_the_number_after_a_gap_does_not_change_the_key() {
    let parts = [
        ' ', '\u{200b}', '-', '\u{2605}', '(', '\u{b4}', '\u{3010}', '\u{332}',
    ];
    let mut texts: Vec<String> = parts[..2].iter().map(char::to_string).collect();
    let mut apart = Vec::new();
    for _ in 1..=4 {
        apart.extend(
            texts
                .iter()
                .filter(|text| equal("Ada", &format!("Ada{text}K7Q2")) != (true, true))
                .cloned(),
        );
        texts = texts
            .iter()
            .flat_map(|text| parts.map(|part| format!("{text}{part}")))
            .collect();
    }
    assert!(apart.is_empty(), "{} texts: {apart:?}", apart.len());
}

#[test]
fn a_last_name_that_reads_as_a_part_of_the_number_is_still_found() {
    assert_eq!(
        not_joined(&[
            ("Ana Vega", "Ana Vega K7Q2"),
            ("Ana Vega", "Ana Vega -- K7Q2"),
            ("Mary Jane", "Mary Jane K7Q2"),
            ("Ana Polo", "Ana P010"),
            ("Ana Vega", "Ana Vega K7Q2 M3N4 P5R6 S8T9"),
        ]),
        []
    );
}

#[test]
fn of_an_end_part_longer_than_a_number_the_name_before_all_of_it_is_found_too() {
    assert_eq!(
        not_joined(&[("Ada", "Ada BCDF K7Q2 M3N4 P5R6 S8T9 V2W3")]),
        []
    );
}

#[test]
fn a_year_reads_as_an_account_number() {
    assert_eq!(
        not_joined(&[("Juan", "Juan 1990"), ("Juan 1985", "Juan 1990")]),
        []
    );
}

#[test]
fn a_name_has_at_most_eleven_readings_and_twenty_two_texts() {
    // Each end part leaves two names, with and without the star before it.
    let name = format!("Ada{}", " \u{2605} K7Q2".repeat(20));
    assert_eq!(readings(&drawn_characters(&name), &[]).len(), 11);
    assert!(NameKey::of(&name, &[]).for_warning().len() <= 22);
}

#[test]
fn an_end_part_that_is_no_account_number_stays_in_the_key() {
    assert_eq!(
        joined(&[
            ("Ada", "Ada Vega"),
            ("Ada", "Ada Will"),
            ("Ada", "Ada Cool"),
            ("Ada", "Ada K7Q"),
            ("Ada", "Ada K7Q2X"),
            ("Ada", "AdaK7Q2"),
            ("Ada", "Ada K7 Q2"),
            ("Ada", "Ada U7U2"),
        ]),
        []
    );
}

#[test]
fn a_name_that_ends_in_a_sign_or_a_picture_keeps_it_before_a_number() {
    assert_eq!(
        not_joined(&[
            ("Ada!", "Ada! K7Q2"),
            ("Ada!!", "Ada!! K7Q2"),
            ("Ada :)", "Ada :) K7Q2"),
            ("Ada (mum)", "Ada (mum) K7Q2"),
            ("Ada (mum)", "Ada (mum) (K7Q2)"),
            ("Ada (mum)", "Ada (mum) \u{3010}K7Q2\u{3011}"),
            ("Ada \u{1f338}", "Ada \u{1f338} K7Q2"),
            ("Ada \u{1f338}", "Ada \u{1f338} - K7Q2"),
            ("Ada \u{1f338}", "Ada \u{1f338} \u{2014} K7Q2"),
            ("Ada \u{2190}", "Ada \u{2190} K7Q2"),
            ("Jose\u{301}", "Jose\u{301}#K7Q2"),
        ]),
        []
    );
    assert_eq!(
        joined(&[
            ("Ada", "Ada: K7Q2"),
            ("Ada", "Ada --"),
            ("Ada", "Ada \u{1f338}"),
            ("Ada", "Ada\u{3010}"),
            ("Ada", "Ada\u{301}#K7Q2"),
        ]),
        []
    );
}

#[test]
fn a_name_that_is_only_a_group_of_a_number_keeps_it() {
    assert_eq!(joined(&[("K7Q2", "M3N4"), ("#K7Q2", "#M3N4")]), []);
}

#[test]
fn the_start_of_a_compared_account_number_is_dropped_with_no_digit_in_it() {
    let numbers = [number_that_starts_with_letters()];
    let plain = NameKey::of("Ada", &numbers);
    let [plain] = plain.for_warning() else {
        panic!("a plain name has one text");
    };

    let imitated = NameKey::of("Ada abcd", &numbers);
    let another = NameKey::of("Ada BCDA", &numbers);

    assert!(imitated.for_warning().contains(plain));
    assert!(!another.for_warning().contains(plain));
}

#[test]
fn names_that_are_only_similar_have_two_keys() {
    assert_eq!(
        joined(&[
            ("Ada L.", "Ada"),
            ("Ada", "Eda"),
            ("Jose", "Jos\u{e9}"),
            ("\u{1f600}", "\u{1f601}"),
        ]),
        []
    );
}

#[test]
fn a_name_of_dots_and_lines_keeps_them() {
    assert_eq!(NameKey::of("._.", &[]).for_warning(), ["._."]);
}

#[test]
fn a_name_that_draws_nothing_has_an_empty_key() {
    let key = NameKey::of(" \u{200b}", &[]);
    assert_eq!(key.for_mark(), [""]);
    assert_eq!(key.for_warning(), [""]);
}

#[test]
fn the_mark_reads_eight_characters_and_the_warning_sixteen() {
    let key = NameKey::of("abcdefghjkopqstuvwxyz", &[]);
    assert_eq!(key.for_mark(), ["abcdefgh"]);
    assert_eq!(key.for_warning(), ["abcdefghjkopqstu"]);
}

#[test]
fn a_difference_after_eight_characters_is_a_mark_and_no_warning() {
    assert_eq!(equal("Alexandra Vega", "Alexandra Kent"), (true, false));
}

#[test]
fn the_name_is_folded_before_it_is_cut() {
    // Cut first, the "rn" at the eighth and ninth place would lose its second half.
    assert_eq!(equal("abcdefgrnk", "abcdefgmk"), (true, true));
    assert_eq!(NameKey::of("abcdefgrnk", &[]).for_mark(), ["abcdefgm"]);
}

#[test]
fn a_combining_mark_counts_with_its_letter() {
    let key = NameKey::of(&"e\u{301}".repeat(20), &[]);
    assert_eq!(key.for_mark(), ["e\u{301}".repeat(8)]);
    assert_eq!(key.for_warning(), ["e\u{301}".repeat(16)]);
}

/// The fold has no rule for these: the skeleton and the case folding leave none of them.
#[test]
fn no_character_folds_to_a_digit_a_capital_or_a_blank_that_a_rule_would_have_to_join() {
    let left: Vec<char> = ('\0'..=char::MAX)
        .filter(|character| {
            NameKey::of(&character.to_string(), &[])
                .for_warning()
                .iter()
                .flat_map(|text| text.chars())
                .any(|one| matches!(one, '0' | '1' | 'A'..='Z') || draws_nothing(one))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn two_names_look_alike_for_a_warning_when_their_keys_share_a_text() {
    let key = |name| NameKey::of(name, &[]);
    let name = key("Ada Lovelace");

    // The number is one of two texts of the second name; the first name has the other one.
    assert!(name.looks_alike_for_warning(&key("ADA L0VELACE K7Q2")));
    assert!(key("ADA L0VELACE K7Q2").looks_alike_for_warning(&name));
    let other = key("Ada Lovelorn");
    assert_eq!(name.for_mark(), other.for_mark(), "equal in 8 characters");
    assert!(!name.looks_alike_for_warning(&other));
    assert!(!other.looks_alike_for_warning(&name));
}
