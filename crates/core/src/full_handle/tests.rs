// SPDX-License-Identifier: AGPL-3.0-only
//! One test per rule of the reader of a typed full handle (spec 3.6.8). The
//! expected suffix bytes are written out from the Crockford alphabet, never
//! computed by the code under test.

use super::*;

const CANONICAL: &str = "alice#K7Q2-M9XD-3F6T-HW48";

/// `K7Q2M9XD3F6THW48` as the bytes its symbols spell (five bits each): K=19, 7=7, Q=23,
/// 2=2, M=20, 9=9, X=29, D=13, 3=3, F=15, 6=6, T=26, H=17, W=28, 4=4, 8=8.
const SUFFIX_BYTES: [u8; 10] = [0x99, 0xEE, 0x2A, 0x27, 0xAD, 0x1B, 0xCD, 0xA8, 0xF0, 0x88];

fn parsed(typed: &str) -> FullHandle {
    FullHandle::parse(typed).expect("a valid full handle")
}

fn refused(typed: &str) -> FullHandleError {
    FullHandle::parse(typed).expect_err("a refused full handle")
}

fn full_handle(name: &str, bytes: [u8; 10]) -> FullHandle {
    FullHandle::new(
        HandleName::normalize(name).expect("canonical name"),
        HandleSuffix::from_bytes(bytes),
    )
}

#[test]
fn a_valid_handle_gives_its_name_and_the_ten_bytes_of_its_suffix() {
    let handle = parsed(CANONICAL);

    assert_eq!(handle.name().as_str(), "alice");
    assert_eq!(handle.suffix().as_bytes(), &SUFFIX_BYTES);
}

#[test]
fn the_edge_symbols_decode_to_all_zero_and_all_one_bytes() {
    assert_eq!(
        parsed("alice#0000-0000-0000-0000").suffix().as_bytes(),
        &[0; 10]
    );
    assert_eq!(
        parsed("alice#ZZZZ-ZZZZ-ZZZZ-ZZZZ").suffix().as_bytes(),
        &[0xFF; 10]
    );
    // The last symbol holds the lowest five bits and the one before it the next three.
    let mut low = [0; 10];
    low[9] = 0x01;
    assert_eq!(parsed("alice#0000000000000001").suffix().as_bytes(), &low);
    low[9] = 0x20;
    assert_eq!(parsed("alice#0000000000000010").suffix().as_bytes(), &low);
}

#[test]
fn every_accepted_variant_of_one_handle_gives_the_one_canonical_text() {
    let variants = [
        CANONICAL,
        "alice#k7q2-m9xd-3f6t-hw48",
        "alice#K7Q2M9XD3F6THW48",
        "alice#k7q2m9xd3f6thw48",
        "alice#K7q2-M9xD-3F6t-Hw48",
        "ALICE#K7Q2-M9XD-3F6T-HW48",
        "ＡＬＩＣＥ#K7Q2-M9XD-3F6T-HW48",
        " \t\r\n\u{c}alice#K7Q2-M9XD-3F6T-HW48 \t\r\n\u{c}",
    ];

    for typed in variants {
        let handle = parsed(typed);
        assert_eq!(handle.to_string(), CANONICAL, "{typed:?}");
        assert_eq!(handle, parsed(CANONICAL), "{typed:?}");
    }
}

#[test]
fn the_canonical_text_reads_back_to_the_same_pair() {
    for (name, bytes) in [
        ("alice", SUFFIX_BYTES),
        ("a.b_c9", [0; 10]),
        ("zed", [0xFF; 10]),
        (
            "bob",
            [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xFF],
        ),
    ] {
        let handle = full_handle(name, bytes);

        let text = handle.to_string();

        assert_eq!(parsed(&text), handle, "{text}");
        assert_eq!(parsed(&text).to_string(), text);
        assert_eq!(handle.clone().into_parts().1.as_bytes(), &bytes);
    }
}

#[test]
fn the_canonical_text_writes_the_suffix_in_upper_case_groups_of_four() {
    let text = full_handle("alice", SUFFIX_BYTES).to_string();

    assert_eq!(text, CANONICAL);
    let (_, tag) = text.split_once('#').unwrap();
    assert_eq!(tag.len(), SUFFIX_GROUPED_CHARACTERS);
    assert!(
        tag.split('-')
            .all(|group| group.len() == crockford::GROUP_SYMBOLS)
    );
}

#[test]
fn the_longest_input_that_can_pass_is_116_bytes_and_one_of_128_with_whitespace_passes_the_cap() {
    // U+1D41A is four bytes and folds to `a` under NFKC: 24 of them are the longest name.
    let longest = format!("{}#K7Q2-M9XD-3F6T-HW48", "\u{1d41a}".repeat(24));
    assert_eq!(longest.len(), 116);
    assert_eq!(parsed(&longest).name().as_str(), "a".repeat(24));

    let padded = format!("{longest}{}", " ".repeat(MAX_FULL_HANDLE_INPUT_BYTES - 116));
    assert_eq!(padded.len(), MAX_FULL_HANDLE_INPUT_BYTES);
    assert_eq!(parsed(&padded), parsed(&longest));
}

#[test]
fn an_input_over_128_bytes_is_refused_before_anything_else_reads_it() {
    let padded = format!("{CANONICAL}{}", " ".repeat(MAX_FULL_HANDLE_INPUT_BYTES));
    let one_over = format!(
        "{CANONICAL}{}",
        " ".repeat(MAX_FULL_HANDLE_INPUT_BYTES + 1 - CANONICAL.len())
    );
    assert_eq!(one_over.len(), MAX_FULL_HANDLE_INPUT_BYTES + 1);

    assert_eq!(refused(&padded), FullHandleError::TooLong);
    assert_eq!(refused(&one_over), FullHandleError::TooLong);
    // Neither the missing `#`, nor a second one, nor a bad name is reported before the size.
    assert_eq!(refused(&"x".repeat(129)), FullHandleError::TooLong);
    assert_eq!(refused(&"#".repeat(129)), FullHandleError::TooLong);
    assert_eq!(refused(&"\u{ff03}".repeat(43)), FullHandleError::TooLong);
}

#[test]
fn a_text_without_a_hash_has_no_suffix() {
    for typed in [
        "alice",
        "",
        "   ",
        "alice K7Q2-M9XD-3F6T-HW48",
        "alice\u{ff03}K7Q2M9XD3F6THW48",
    ] {
        assert_eq!(refused(typed), FullHandleError::MissingTag, "{typed:?}");
    }
}

#[test]
fn a_text_with_two_or_more_hashes_is_refused_wherever_they_are() {
    for typed in [
        "alice#K7Q2-M9XD-3F6T-HW48#",
        "alice##K7Q2-M9XD-3F6T-HW48",
        "al#ice#K7Q2-M9XD-3F6T-HW48",
        "#alice#K7Q2-M9XD-3F6T-HW48",
        "alice#K7Q2-M9XD#3F6T-HW48",
        "a#b#c#d",
    ] {
        assert_eq!(
            refused(typed),
            FullHandleError::SeveralSeparators,
            "{typed:?}"
        );
    }
}

#[test]
fn a_full_width_hash_is_never_a_separator_and_the_name_rules_refuse_it() {
    assert_eq!(
        refused("alice\u{ff03}x#K7Q2-M9XD-3F6T-HW48"),
        FullHandleError::Name(HandleNameError::InvalidCharacter)
    );
}

#[test]
fn whitespace_is_dropped_at_both_ends_only() {
    let name_rule = FullHandleError::Name(HandleNameError::InvalidCharacter);
    for (typed, expected) in [
        ("alice #K7Q2-M9XD-3F6T-HW48", name_rule),
        ("al ice#K7Q2-M9XD-3F6T-HW48", name_rule),
        ("alice\t#K7Q2-M9XD-3F6T-HW48", name_rule),
        ("alice\u{a0}#K7Q2-M9XD-3F6T-HW48", name_rule),
        ("alice#K7Q2 M9XD 3F6T HW48", FullHandleError::BadTag),
        ("alice# K7Q2-M9XD-3F6T-HW48", FullHandleError::BadTag),
        ("alice#K7Q2-M9XD-3F6T-HW48\u{b}", FullHandleError::BadTag),
        ("alice#K7Q2-M9XD-3F6T-HW48\u{a0}", FullHandleError::BadTag),
    ] {
        assert_eq!(refused(typed), expected, "{typed:?}");
    }
}

#[test]
fn dashes_are_at_all_three_group_spots_or_none() {
    for tag in [
        "K7Q2-M9XD-3F6T-HW48-",
        "-K7Q2-M9XD-3F6T-HW48",
        "K7Q2-M9XD3F6T-HW48",
        "K7Q2M9XD-3F6T-HW48",
        "K7Q2-M9XD-3F6THW48",
        "K7Q-2M9XD-3F6T-HW48",
        "K7Q2--M9XD-3F6T-HW4",
        "K7Q2-M9X-D3F6T-HW48",
        "K7Q2_M9XD_3F6T_HW48",
        "K7Q2.M9XD.3F6T.HW48",
        "K7Q2\u{2013}M9XD\u{2013}3F6T\u{2013}HW48",
        "K7Q2-M9XD-3F6T-HW4",
        "K7Q2M9XD3F6THW4",
        "K7Q2M9XD3F6THW48K",
        "K7Q2M9XD3F6THW48-",
        "----------------",
        "",
    ] {
        let typed = format!("alice#{tag}");
        assert_eq!(refused(&typed), FullHandleError::BadTag, "{typed:?}");
    }
}

#[test]
fn the_letters_i_l_o_and_u_are_refused_never_read_as_another_symbol() {
    for letter in ['I', 'L', 'O', 'U', 'i', 'l', 'o', 'u'] {
        for position in [0, 5, 15] {
            let mut symbols: Vec<char> = "K7Q2M9XD3F6THW48".chars().collect();
            symbols[position] = letter;
            let grouped = format!(
                "alice#{}-{}-{}-{}",
                symbols[0..4].iter().collect::<String>(),
                symbols[4..8].iter().collect::<String>(),
                symbols[8..12].iter().collect::<String>(),
                symbols[12..16].iter().collect::<String>(),
            );
            let plain = format!("alice#{}", symbols.iter().collect::<String>());

            assert_eq!(refused(&grouped), FullHandleError::BadTag, "{grouped}");
            assert_eq!(refused(&plain), FullHandleError::BadTag, "{plain}");
        }
    }
    // The three symbols they are often mistaken for stay valid and mean what they say.
    assert!(FullHandle::parse("alice#1111-0000-0000-0000").is_ok());
}

#[test]
fn a_suffix_with_a_character_outside_ascii_or_the_alphabet_is_refused() {
    for tag in [
        "K7Q2-M9XD-3F6T-HW4\u{e9}",
        "K7Q2-M9XD-3F6T-HW4\u{ff18}",
        "K7Q2M9XD3F6THW4\u{e9}",
        // 16 and 19 bytes with fewer characters: they pass the length check.
        "K7Q2M9XD3F6THW\u{e9}",
        "K7Q2M9XD3F6TH\u{ff10}",
        "K7Q2-M9XD-3F6T-HW\u{e9}",
        "K7Q2-M9XD-3F6T-H\u{ff10}",
        "\u{ff2b}7Q2M9XD3F6THW48",
        "K7Q2-M9XD-3F6T-HW4=",
        "K7Q2-M9XD-3F6T-HW4*",
    ] {
        let typed = format!("alice#{tag}");
        assert_eq!(refused(&typed), FullHandleError::BadTag, "{typed:?}");
    }
}

#[test]
fn the_suffix_is_read_before_the_name() {
    assert_eq!(refused("9#K7Q2"), FullHandleError::BadTag);
}

#[test]
fn a_name_that_breaks_a_rule_of_the_format_is_refused_with_that_rule() {
    for (typed, rule) in [
        ("#K7Q2-M9XD-3F6T-HW48", HandleNameError::TooShort),
        ("ab#K7Q2-M9XD-3F6T-HW48", HandleNameError::TooShort),
        (
            "9lives#K7Q2-M9XD-3F6T-HW48",
            HandleNameError::MustStartWithLetter,
        ),
        (
            "ali-ce#K7Q2-M9XD-3F6T-HW48",
            HandleNameError::InvalidCharacter,
        ),
        (
            "alice_#K7Q2-M9XD-3F6T-HW48",
            HandleNameError::EndsWithSeparator,
        ),
        ("a@b.cc#K7Q2-M9XD-3F6T-HW48", HandleNameError::EmailShape),
        (
            "abcdefghijklmnopqrstuvwxy#K7Q2-M9XD-3F6T-HW48",
            HandleNameError::TooLong,
        ),
    ] {
        assert_eq!(refused(typed), FullHandleError::Name(rule), "{typed:?}");
    }
}

#[test]
fn a_reserved_name_is_not_checked_here_so_a_lookup_can_drop_what_the_verifier_refuses() {
    assert_eq!(parsed("admin#K7Q2-M9XD-3F6T-HW48").name().as_str(), "admin");
}

#[test]
fn no_refusal_shows_a_byte_of_the_input_in_its_text_or_its_debug_form() {
    let marker = '\u{416}';
    let long = marker.to_string().repeat(65);
    assert_eq!(long.len(), 130);
    let inputs = [
        long,
        format!("{marker}{marker}"),
        format!("{marker}#{marker}#{marker}"),
        format!("alice#{marker}{marker}"),
        format!("{marker}{marker}{marker}#K7Q2-M9XD-3F6T-HW48"),
        format!("ali{marker}ce#K7Q2-M9XD-3F6T-HW48"),
        format!("9{marker}#K7Q2-M9XD-3F6T-HW48"),
    ];

    let mut kinds = Vec::new();
    for typed in &inputs {
        let error = refused(typed);
        let (shown, debug) = (error.to_string(), format!("{error:?}"));
        assert!(!shown.contains(marker), "{shown}");
        assert!(!debug.contains(marker), "{debug}");
        kinds.push(std::mem::discriminant(&error));
    }

    kinds.sort_by_key(|kind| format!("{kind:?}"));
    kinds.dedup();
    assert_eq!(kinds.len(), 5, "the inputs reach every kind of refusal");
}
