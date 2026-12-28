// SPDX-License-Identifier: AGPL-3.0-only
//! The username rules of spec 3.6.3, one behaviour per test, each refusal with
//! a valid twin of the same shape.

use super::*;

fn normalized(typed: &str) -> Result<String, HandleNameError> {
    HandleName::normalize(typed).map(|name| name.as_str().to_owned())
}

fn received(bytes: &[u8]) -> Result<String, HandleNameError> {
    HandleName::from_canonical(bytes).map(|name| name.as_str().to_owned())
}

/// The reserved names the spec lists as the config default (spec 3.6.3).
fn spec_reserved() -> ReservedNames {
    ReservedNames::new([
        "pigeon",
        "admin",
        "administrator",
        "support",
        "system",
        "security",
        "root",
    ])
    .expect("canonical list")
}

#[test]
fn typed_capitals_become_lower_case() {
    assert_eq!(normalized("Alice"), Ok("alice".to_owned()));
    assert_eq!(normalized("BOB_2.X"), Ok("bob_2.x".to_owned()));
}

#[test]
fn full_width_and_compatibility_characters_fold_to_ascii() {
    // Full-width letters, a ligature, mathematical bold, the Kelvin sign and
    // a superscript digit: NFKC maps each to plain ASCII.
    assert_eq!(
        normalized("\u{ff41}\u{ff4c}\u{ff49}\u{ff43}\u{ff45}"),
        Ok("alice".to_owned())
    );
    assert_eq!(normalized("\u{fb01}ona"), Ok("fiona".to_owned()));
    assert_eq!(
        normalized("\u{1d41a}\u{1d425}\u{1d422}"),
        Ok("ali".to_owned())
    );
    assert_eq!(normalized("\u{212a}ate"), Ok("kate".to_owned()));
    assert_eq!(normalized("bob\u{b2}"), Ok("bob2".to_owned()));
}

#[test]
fn sharp_s_folds_to_two_s_as_unicode_case_folding_says() {
    assert_eq!(normalized("stra\u{df}e"), Ok("strasse".to_owned()));
    assert_eq!(normalized("STRA\u{1e9e}E"), Ok("strasse".to_owned()));
}

#[test]
fn cyrillic_and_greek_lookalikes_are_refused_not_mapped() {
    // Cyrillic a (U+0430), Cyrillic er and o, Greek alpha and omicron: each
    // looks like a Latin letter and survives NFKC and folding unchanged.
    for typed in [
        "\u{430}lice",
        "p\u{430}ypal",
        "\u{440}\u{43e}ot",
        "\u{3b1}lice",
        "b\u{3bf}b",
    ] {
        assert_eq!(
            normalized(typed),
            Err(HandleNameError::InvalidCharacter),
            "{typed}"
        );
    }
    assert_eq!(normalized("paypal"), Ok("paypal".to_owned()));
}

#[test]
fn accents_invisible_characters_and_the_dotted_capital_i_are_refused() {
    for typed in ["alic\u{e9}", "al\u{200d}ice", "al\u{200b}ice", "\u{130}nci"] {
        assert_eq!(
            normalized(typed),
            Err(HandleNameError::InvalidCharacter),
            "{typed}"
        );
    }
}

#[test]
fn a_name_has_three_to_twenty_four_characters() {
    assert_eq!(normalized("ab"), Err(HandleNameError::TooShort));
    assert_eq!(normalized("abc"), Ok("abc".to_owned()));
    let longest = "a".repeat(24);
    assert_eq!(normalized(&longest), Ok(longest.clone()));
    assert_eq!(normalized(&"a".repeat(25)), Err(HandleNameError::TooLong));
    assert_eq!(received(&[b'a'; 25]), Err(HandleNameError::TooLong));
    assert_eq!(received(b"ab"), Err(HandleNameError::TooShort));
}

#[test]
fn very_long_typed_text_is_refused_as_too_long() {
    assert_eq!(
        normalized(&"\u{ff41}".repeat(10_000)),
        Err(HandleNameError::TooLong)
    );
}

#[test]
fn an_at_sign_is_an_email_shape_even_in_full_width() {
    assert_eq!(
        normalized("alice@example.com"),
        Err(HandleNameError::EmailShape)
    );
    assert_eq!(
        normalized("alice\u{ff20}mail"),
        Err(HandleNameError::EmailShape)
    );
    assert_eq!(normalized("@lice"), Err(HandleNameError::EmailShape));
    assert_eq!(received(b"bob@x"), Err(HandleNameError::EmailShape));
}

#[test]
fn seven_digits_are_a_phone_shape_and_six_are_not() {
    assert_eq!(normalized("a123456"), Ok("a123456".to_owned()));
    assert_eq!(normalized("a1234567"), Err(HandleNameError::PhoneShape));
    assert_eq!(
        normalized("tel.555.123.4567"),
        Err(HandleNameError::PhoneShape)
    );
    assert_eq!(normalized("a1.2_3.4_5.6"), Ok("a1.2_3.4_5.6".to_owned()));
}

#[test]
fn an_international_phone_number_is_refused_for_its_plus_sign() {
    assert_eq!(
        normalized("+15551234567"),
        Err(HandleNameError::InvalidCharacter)
    );
}

#[test]
fn only_letters_digits_underscore_and_dot_are_allowed() {
    assert_eq!(normalized("a.b_c9"), Ok("a.b_c9".to_owned()));
    for typed in ["al-ice", "al ice", "al#ice", "al/ice"] {
        assert_eq!(
            normalized(typed),
            Err(HandleNameError::InvalidCharacter),
            "{typed}"
        );
    }
}

#[test]
fn a_name_starts_with_a_letter() {
    for typed in ["1alice", "_alice", ".alice"] {
        assert_eq!(
            normalized(typed),
            Err(HandleNameError::MustStartWithLetter),
            "{typed}"
        );
    }
    assert_eq!(normalized("alice1"), Ok("alice1".to_owned()));
}

#[test]
fn a_name_does_not_end_with_a_separator() {
    assert_eq!(
        normalized("alice."),
        Err(HandleNameError::EndsWithSeparator)
    );
    assert_eq!(
        normalized("alice_"),
        Err(HandleNameError::EndsWithSeparator)
    );
    assert_eq!(normalized("alice_b"), Ok("alice_b".to_owned()));
}

#[test]
fn two_separators_in_a_row_are_refused_in_every_combination() {
    for typed in ["al..ice", "al__ice", "al._ice", "al_.ice"] {
        assert_eq!(
            normalized(typed),
            Err(HandleNameError::ConsecutiveSeparators),
            "{typed}"
        );
    }
    assert_eq!(normalized("a.l_i.ce"), Ok("a.l_i.ce".to_owned()));
}

#[test]
fn a_received_name_is_checked_and_never_normalised() {
    assert_eq!(received(b"alice"), Ok("alice".to_owned()));
    assert_eq!(received(b"Alice"), Err(HandleNameError::InvalidCharacter));
    assert_eq!(
        received("\u{ff41}lice".as_bytes()),
        Err(HandleNameError::InvalidCharacter)
    );
    assert_eq!(
        received(b"al\xffce"),
        Err(HandleNameError::InvalidCharacter)
    );
}

#[test]
fn a_reserved_name_is_refused_also_when_typed_in_capitals() {
    let reserved = spec_reserved();
    let admin = HandleName::normalize("ADMIN").expect("valid form");
    assert_eq!(reserved.check(&admin), Err(HandleNameError::Reserved));
    let admin1 = HandleName::normalize("admin1").expect("valid form");
    assert_eq!(reserved.check(&admin1), Ok(()));
}

#[test]
fn a_reserved_list_gives_its_names_in_the_order_of_the_config() {
    let reserved = ReservedNames::new(["root", "admin", "a.team"]).expect("valid list");
    let names: Vec<&str> = reserved.names().collect();
    assert_eq!(names, ["root", "admin", "a.team"]);
}

#[test]
fn an_empty_reserved_list_reserves_nothing() {
    let none = ReservedNames::new(Vec::<String>::new()).expect("empty list");
    let admin = HandleName::normalize("admin").expect("valid form");
    assert_eq!(none.check(&admin), Ok(()));
}

#[test]
fn a_reserved_list_with_a_non_canonical_entry_is_refused() {
    assert_eq!(
        ReservedNames::new(["root", "Admin"]),
        Err(ReservedNamesError::NotCanonical {
            index: 1,
            reason: HandleNameError::InvalidCharacter
        })
    );
}

#[test]
fn a_reserved_list_with_a_repeated_entry_is_refused() {
    assert_eq!(
        ReservedNames::new(["root", "admin", "root"]),
        Err(ReservedNamesError::Duplicate { index: 2 })
    );
}

#[test]
fn the_debug_form_shows_the_name_which_is_public() {
    let alice = HandleName::normalize("alice").expect("valid");
    assert_eq!(format!("{alice:?}"), "HandleName(\"alice\")");
}

/// `tests/vectors/handle_fold.txt`: every code point whose NFKC, then Unicode
/// default case folding, gives only name characters, written by the Python
/// oracle (`handle_entry_oracle.py --print-fold`, Unicode 16.0).
const FOLD_TABLE: &str = include_str!("../../../tests/vectors/handle_fold.txt");

/// Code points that fold to name characters only from Unicode 17.0 on:
/// `unicode-normalization` 0.1.25 is on Unicode 17.0, the oracle's Python on
/// 16.0. Each row is exact, so any other difference still fails the test.
const ADDED_IN_UNICODE_17: &[(u32, &str)] = &[(0xA7F1, "s")];

/// Walks every code point through NFKC and [`push_case_folded`] and keeps
/// those whose result is only name characters, as the oracle does: the two
/// sets must be equal both ways (with the Unicode 17.0 rows above), so a
/// Unicode change on either side fails here.
#[test]
fn every_code_point_folds_to_the_same_name_characters_as_the_unicode_reference() {
    let mut expected: std::collections::BTreeMap<u32, String> = FOLD_TABLE
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (code, result) = line.split_once(" = ").expect("a table row");
            let code = u32::from_str_radix(code.trim_start_matches("U+"), 16).expect("hex");
            (code, result.to_owned())
        })
        .collect();
    for (code, result) in ADDED_IN_UNICODE_17 {
        assert_eq!(
            expected.insert(*code, (*result).to_owned()),
            None,
            "{code:x}"
        );
    }
    let mut found = std::collections::BTreeMap::new();
    for character in (0..=0x10_FFFF_u32).filter_map(char::from_u32) {
        let mut folded = String::new();
        for normalized in character.to_string().nfkc() {
            push_case_folded(&mut folded, normalized);
        }
        if !folded.is_empty() && folded.bytes().all(is_name_byte) {
            found.insert(u32::from(character), folded);
        }
    }
    let only_in_rust: Vec<_> = found
        .iter()
        .filter(|(code, result)| expected.get(code) != Some(result))
        .collect();
    let only_in_table: Vec<_> = expected
        .iter()
        .filter(|(code, result)| found.get(code) != Some(result))
        .collect();
    assert!(
        only_in_rust.is_empty() && only_in_table.is_empty(),
        "only in Rust: {only_in_rust:x?}; only in the table: {only_in_table:x?}"
    );
    assert_eq!(found.len(), 1325);
}
