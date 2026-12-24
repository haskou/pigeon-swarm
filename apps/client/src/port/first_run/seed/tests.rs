// SPDX-License-Identifier: AGPL-3.0-only
//! The seed sheet and the spelling of a group.

use std::fmt::{Debug, Display};

use super::{SEED_GROUPS, SeedGroup, SeedSheet, spell_seed_group};
use crate::test_probes::{english, implements};
use crate::text::spoken::{SpokenWords, spell_group};

/// The English spoken words of the client.
fn english_words() -> SpokenWords {
    SpokenWords::of(&english())
}

/// A text with the form of a seed display, made for these tests: group `n`
/// is the letter of its place four times, then the check letter `x`. It is
/// derived from no key.
fn planted_text() -> String {
    let mut text = String::new();
    for letter in "abcdefghijklmnop".chars() {
        text.extend([letter; 4]);
        text.push('x');
    }
    text
}

#[test]
fn a_sheet_has_sixteen_groups_in_order() {
    let text = planted_text();
    let sheet = SeedSheet::new(&text).expect("the planted text has the form of a seed");
    let groups: Vec<SeedGroup<'_>> = sheet.groups().collect();
    assert_eq!(groups.len(), SEED_GROUPS);
    let numbers: Vec<u8> = groups.iter().map(|group| group.number).collect();
    assert_eq!(numbers, (1..=16).collect::<Vec<u8>>());
    assert_eq!(groups[0].data, "aaaa");
    assert_eq!(groups[6].data, "gggg");
    assert_eq!(groups[15].data, "pppp");
}

#[test]
fn a_group_keeps_its_check_letter_apart_from_its_four_characters() {
    let text = "3my6k".repeat(16);
    let sheet = SeedSheet::new(&text).expect("the text has the form of a seed");
    for group in sheet.groups() {
        assert_eq!(group.data, "3my6");
        assert_eq!(group.check, "k");
    }
}

#[test]
fn a_text_of_another_length_is_no_sheet() {
    assert!(SeedSheet::new("").is_none());
    assert!(SeedSheet::new(&"a".repeat(79)).is_none());
    assert!(SeedSheet::new(&"a".repeat(81)).is_none());
    assert!(SeedSheet::new(&"a".repeat(64)).is_none());
}

#[test]
fn a_text_with_a_character_outside_the_seed_alphabet_is_no_sheet() {
    let mut upper = "a".repeat(79);
    upper.push('A');
    assert!(SeedSheet::new(&upper).is_none());
    let mut spaced = "a".repeat(79);
    spaced.push(' ');
    assert!(SeedSheet::new(&spaced).is_none());
    // 40 two-byte letters are 80 bytes and no seed.
    assert!(SeedSheet::new(&"é".repeat(40)).is_none());
}

#[test]
fn the_probe_sees_a_trait_that_is_implemented() {
    assert!(implements!(String: Debug));
    assert!(implements!(String: Display));
    assert!(implements!(String: Clone));
}

#[test]
fn a_sheet_and_a_group_cannot_be_printed_or_copied() {
    assert!(!implements!(SeedSheet<'static>: Debug));
    assert!(!implements!(SeedSheet<'static>: Display));
    assert!(!implements!(SeedSheet<'static>: Clone));
    assert!(!implements!(SeedGroup<'static>: Debug));
    assert!(!implements!(SeedGroup<'static>: Display));
    assert!(!implements!(SeedGroup<'static>: Clone));
}

#[test]
fn zero_and_the_letter_o_are_spoken_apart() {
    assert_eq!(*spell_group("0o", &english_words()), "zero, letter o");
}

#[test]
fn one_and_the_letter_l_are_spoken_apart() {
    assert_eq!(*spell_group("1l", &english_words()), "one, letter l");
}

#[test]
fn a_group_is_spelled_character_by_character() {
    assert_eq!(*spell_group("3my6", &english_words()), "three, m, y, six");
    assert_eq!(*spell_group("lmsc", &english_words()), "letter l, m, s, c");
    assert_eq!(
        *spell_group("y0l1", &english_words()),
        "y, zero, letter l, one"
    );
    assert_eq!(
        *spell_group("ozo9", &english_words()),
        "letter o, z, letter o, nine"
    );
}

#[test]
fn every_digit_has_its_word() {
    assert_eq!(
        *spell_group("0123456789", &english_words()),
        "zero, one, two, three, four, five, six, seven, eight, nine"
    );
}

#[test]
fn the_symbols_of_an_account_number_are_spelled_the_same_way() {
    assert_eq!(*spell_group("4HTD", &english_words()), "four, H, T, D");
    assert_eq!(*spell_group("9P2K", &english_words()), "nine, P, two, K");
}

#[test]
fn an_empty_group_is_spelled_as_nothing() {
    assert_eq!(*spell_group("", &english_words()), "");
}

/// The group `data` with the check letter `check`, as a sheet gives it.
const fn group<'a>(data: &'a str, check: &'a str) -> SeedGroup<'a> {
    SeedGroup {
        number: 7,
        data,
        check,
    }
}

#[test]
fn a_seed_group_is_spelled_with_its_check_letter_named_as_such() {
    let words = english_words();
    for (data, check, spoken) in [
        ("hgc4", "a", "h, g, c, four, check letter: a"),
        ("lmsc", "0", "letter l, m, s, c, check letter: zero"),
        (
            "0o1l",
            "o",
            "zero, letter o, one, letter l, check letter: letter o",
        ),
        ("aaaa", "l", "a, a, a, a, check letter: letter l"),
    ] {
        assert_eq!(*spell_seed_group(&group(data, check), &words), spoken);
    }
}

#[test]
fn a_spelled_seed_group_is_a_wiping_buffer_written_in_one_allocation() {
    let long = SpokenWords::of(&crate::text::probe::texts());
    for words in [english_words(), long] {
        for (data, check) in [("3my6", "k"), ("0o1l", "0"), ("lmsc", "o")] {
            let spelled: zeroize::Zeroizing<String> = spell_seed_group(&group(data, check), &words);
            assert_eq!(spelled.capacity(), spelled.len(), "{data}");
        }
    }
}

#[test]
fn a_spelled_group_is_a_wiping_buffer_written_in_one_allocation() {
    // The spelling is as secret as the group: it is wiped when it is dropped, and it is
    // written into a buffer of the exact size, so no smaller buffer with a part of it was
    // freed on the way.
    for group in ["3my6", "0o1l", "lmsc", "9P2K", "é0ß1", "x", ""] {
        let spelled: zeroize::Zeroizing<String> = spell_group(group, &english_words());
        assert_eq!(spelled.capacity(), spelled.len(), "{group}");
    }
}
