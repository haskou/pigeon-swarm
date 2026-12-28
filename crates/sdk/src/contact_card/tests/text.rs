// SPDX-License-Identifier: AGPL-3.0-only
//! The text form of a card: one canonical text per card, the order of the
//! reader's checks, and refusals that hold nothing of the input.

use pigeon_proto::crockford;

use super::*;

/// The text of `card_of(1)`: the card bytes through Python's
/// `base64.b32encode` with the Crockford alphabet substituted, not through the
/// codec under test.
const KNOWN_TEXT: &str = "PIGEON://CARD/09PV7YXE6M2VJKSVVWXS3283P8JN7Q3T0KF2X3DAJ9ST33F6CYNEY0805M20M0000430Z8D50CH00801040G2081040G2081040G2081040G2081040G2081040G208104";

fn refusal(text: &str) -> ContactCardError {
    ContactCard::from_text(text).unwrap_err()
}

/// `KNOWN_TEXT` with the symbol at `index` of its body replaced.
fn known_text_with(index: usize, replacement: char) -> String {
    let mut text = KNOWN_TEXT.to_owned();
    let at = CARD_TEXT_PREFIX.len() + index;
    text.replace_range(at..=at, &replacement.to_string());
    text
}

#[test]
fn a_known_card_has_the_text_computed_outside_the_codec() {
    assert_eq!(card_of(1).to_text(), KNOWN_TEXT);
    assert_eq!(ContactCard::from_text(KNOWN_TEXT).unwrap(), card_of(1));
}

#[test]
fn a_card_round_trips_through_its_text_for_one_to_four_nodes() {
    for count in 1..=4 {
        let card = card_of(count);
        let text = card.to_text();
        assert!(text.starts_with(CARD_TEXT_PREFIX));
        assert_eq!(ContactCard::from_text(&text).unwrap(), card);
    }
}

#[test]
fn the_largest_card_has_a_text_of_the_stated_length_and_round_trips() {
    let card = card_of_the_longest_addresses();
    let text = card.to_text();
    assert_eq!(text.len(), 1714);
    assert_eq!(text.len(), MAX_CARD_TEXT_BYTES);
    assert_eq!(ContactCard::from_text(&text).unwrap(), card);
}

#[test]
fn the_raw_cap_is_the_longest_text_and_a_crlf() {
    assert_eq!(MAX_CARD_TEXT_INPUT_BYTES, 1716);
    let text = card_of_the_longest_addresses().to_text();
    let with_crlf = format!("{text}\r\n");
    assert_eq!(with_crlf.len(), MAX_CARD_TEXT_INPUT_BYTES);
    assert_eq!(
        ContactCard::from_text(&with_crlf).unwrap(),
        card_of_the_longest_addresses()
    );
}

#[test]
fn an_input_over_the_raw_cap_is_refused_before_the_prefix_is_read() {
    // 1716 bytes of a wrong text reach the prefix check; one byte more never
    // does, so the order of the two checks is proved.
    assert_eq!(refusal(&"x".repeat(1716)), ContactCardError::WrongPrefix);
    assert_eq!(refusal(&"x".repeat(1717)), ContactCardError::TooLarge);
    let long_but_right = format!("{}\r\n\n", card_of_the_longest_addresses().to_text());
    assert_eq!(refusal(&long_but_right), ContactCardError::TooLarge);
}

#[test]
fn one_trailing_lf_or_crlf_is_dropped_and_nothing_else() {
    for end in ["\n", "\r\n"] {
        let text = format!("{KNOWN_TEXT}{end}");
        assert_eq!(ContactCard::from_text(&text).unwrap(), card_of(1));
    }
    for end in ["\n\n", "\r\n\r\n", "\r", "\n\r", " ", "\t"] {
        let text = format!("{KNOWN_TEXT}{end}");
        assert_eq!(refusal(&text), ContactCardError::InvalidSymbol, "{end:?}");
    }
}

#[test]
fn a_prefix_in_another_case_or_another_scheme_is_refused() {
    let body = &KNOWN_TEXT[CARD_TEXT_PREFIX.len()..];
    for prefix in [
        "pigeon://card/",
        "Pigeon://CARD/",
        "PIGEON://card/",
        "PIGEON://INVITE/",
        "PIGEON://CARD",
        "PIGEON:/CARD/",
        "",
    ] {
        assert_eq!(
            refusal(&format!("{prefix}{body}")),
            ContactCardError::WrongPrefix,
            "{prefix:?}"
        );
    }
    assert_eq!(refusal(""), ContactCardError::WrongPrefix);
}

#[test]
fn a_leading_or_interior_space_is_refused() {
    assert_eq!(
        refusal(&format!(" {KNOWN_TEXT}")),
        ContactCardError::WrongPrefix
    );
    assert_eq!(
        refusal(&format!("\n{KNOWN_TEXT}")),
        ContactCardError::WrongPrefix
    );
    let (head, tail) = KNOWN_TEXT.split_at(40);
    for gap in [" ", "\t", "\n", "\u{a0}", "-"] {
        assert_eq!(
            refusal(&format!("{head}{gap}{tail}")),
            ContactCardError::InvalidSymbol,
            "{gap:?}"
        );
    }
}

#[test]
fn a_lower_case_symbol_is_a_second_spelling_and_is_refused() {
    assert_eq!(
        refusal(&known_text_with(3, 'v')),
        ContactCardError::InvalidSymbol
    );
    let lower_body = format!(
        "{CARD_TEXT_PREFIX}{}",
        KNOWN_TEXT[CARD_TEXT_PREFIX.len()..].to_ascii_lowercase()
    );
    assert_eq!(refusal(&lower_body), ContactCardError::InvalidSymbol);
    assert_eq!(
        refusal(&KNOWN_TEXT.to_ascii_lowercase()),
        ContactCardError::WrongPrefix
    );
}

#[test]
fn a_character_outside_the_alphabet_is_refused() {
    for character in ['I', 'L', 'O', 'U', '=', '!', 'é', '\u{0}'] {
        assert_eq!(
            refusal(&known_text_with(5, character)),
            ContactCardError::InvalidSymbol,
            "{character:?}"
        );
    }
}

#[test]
fn a_whole_symbol_of_padding_is_refused() {
    assert_eq!(
        refusal(&format!("{KNOWN_TEXT}0")),
        ContactCardError::InvalidEncoding
    );
    let shorter = &KNOWN_TEXT[..KNOWN_TEXT.len() - 1];
    assert_eq!(refusal(shorter), ContactCardError::InvalidEncoding);
}

#[test]
fn a_padding_bit_that_is_not_zero_is_refused() {
    // The last symbol is `4` (00100): its two low bits are padding.
    assert!(KNOWN_TEXT.ends_with('4'));
    let last = KNOWN_TEXT.len() - CARD_TEXT_PREFIX.len() - 1;
    for symbol in ['5', '6', '7'] {
        assert_eq!(
            refusal(&known_text_with(last, symbol)),
            ContactCardError::InvalidEncoding,
            "{symbol}"
        );
    }
}

#[test]
fn a_text_with_no_symbols_is_a_truncated_card() {
    assert_eq!(refusal(CARD_TEXT_PREFIX), ContactCardError::Truncated);
}

#[test]
fn the_card_checks_run_on_the_decoded_bytes() {
    let text_of = |bytes: &[u8]| format!("{CARD_TEXT_PREFIX}{}", crockford::encode(bytes).as_str());
    let mut version_1 = card_of(1).encode();
    version_1[0] = 1;
    assert_eq!(
        refusal(&text_of(&version_1)),
        ContactCardError::UnknownVersion
    );
    let mut trailing = card_of(1).encode();
    trailing.push(0);
    assert_eq!(
        refusal(&text_of(&trailing)),
        ContactCardError::TrailingBytes
    );
}

#[test]
fn the_checks_run_in_the_stated_order() {
    // A wrong prefix wins over bad symbols, bad symbols over a bad count.
    assert_eq!(refusal("pigeon://card/!!!"), ContactCardError::WrongPrefix);
    assert_eq!(
        refusal(&format!("{CARD_TEXT_PREFIX}!!!")),
        ContactCardError::InvalidSymbol
    );
    assert_eq!(
        refusal(&format!("{CARD_TEXT_PREFIX}000")),
        ContactCardError::InvalidEncoding
    );
}

#[test]
fn a_pasted_invitation_is_refused_and_none_of_it_is_echoed() {
    let invitation = "PIGEON://INVITE/QXJ7TOKENZ8M2K4";
    let error = refusal(invitation);
    assert_eq!(error, ContactCardError::WrongPrefix);
    for shown in [format!("{error}"), format!("{error:?}")] {
        assert!(
            !shown.contains("QXJ7") && !shown.contains("INVITE"),
            "{shown}"
        );
    }
}

#[test]
fn no_refusal_shows_a_byte_a_character_an_index_or_a_length_of_the_input() {
    let marker = "QXJ7";
    let inputs = [
        format!("{marker}{KNOWN_TEXT}"),
        format!("{CARD_TEXT_PREFIX}{marker}"),
        format!("{CARD_TEXT_PREFIX}{marker}q"),
        format!("{KNOWN_TEXT}{marker}0"),
        "x".repeat(1717),
        "x".repeat(7),
    ];
    for input in inputs {
        let error = refusal(&input);
        for shown in [format!("{error}"), format!("{error:?}")] {
            assert!(!shown.contains(marker), "{shown}");
            assert!(!shown.chars().any(|c| c.is_ascii_digit()), "{shown}");
        }
    }
    for error in [
        ContactCardError::WrongPrefix,
        ContactCardError::InvalidSymbol,
        ContactCardError::InvalidEncoding,
    ] {
        assert!(!error.to_string().chars().any(|c| c.is_ascii_digit()));
    }
}

#[test]
fn every_text_the_reader_accepts_is_the_canonical_text_of_its_card() {
    let mut random = Xorshift(SEED);
    let account = account();
    let alphabet: Vec<char> = "0123456789ABCDEFGHJKMNPQRSTVWXYZabcxyz \n"
        .chars()
        .collect();
    let (mut cases, mut accepted) = (0_u32, 0_u32);
    while cases < 20_000 {
        let card = card_for(&account, u8::try_from(1 + random.below(4)).unwrap());
        let mut chars: Vec<char> = card.to_text().chars().collect();
        let at = random.below(chars.len());
        match random.below(3) {
            0 => chars[at] = alphabet[random.below(alphabet.len())],
            1 => chars.insert(at, alphabet[random.below(alphabet.len())]),
            _ => {
                chars.remove(at);
            }
        }
        let text: String = chars.into_iter().collect();
        cases += 1;
        if let Ok(read) = ContactCard::from_text(&text) {
            accepted += 1;
            let canonical = read.to_text();
            let framed = text.strip_suffix('\n').unwrap_or(&text);
            assert_eq!(framed, canonical, "seed {SEED:#x}, case {cases}");
        }
    }
    assert!(accepted >= 100, "only {accepted} of {cases} were accepted");
}

#[test]
fn random_text_never_panics_the_text_reader() {
    let mut random = Xorshift(SEED);
    let alphabet: Vec<char> = "0123456789ABCDEFGHJKMNPQRSTVWXYZ/:\r\n é".chars().collect();
    for _ in 0..20_000 {
        let length = random.below(MAX_CARD_TEXT_INPUT_BYTES / 4);
        let body: String = (0..length)
            .map(|_| alphabet[random.below(alphabet.len())])
            .collect();
        let _ = ContactCard::from_text(&format!("{CARD_TEXT_PREFIX}{body}"));
        let _ = ContactCard::from_text(&body);
    }
}
