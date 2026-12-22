// SPDX-License-Identifier: AGPL-3.0-only
//! What a search asks the library for, and the read of a pasted card text in
//! the client: it reaches the text reader of the account library as pasted, and
//! a refusal keeps its typed fault. The case table of the reader (spellings,
//! line ends, padding, every size edge) is in the library; these tests hold the
//! wiring. A card cannot be made outside the library, so they read a text
//! worked out apart from it (a script writing the card bytes in upper-case
//! Crockford base32).

use pigeon_sdk::contact_card::{CARD_TEXT_PREFIX, MAX_CARD_TEXT_BYTES, MAX_CARD_TEXT_INPUT_BYTES};
use pigeon_sdk::profile::username::HandleLookup;

use super::{Asked, asked_of, card_of_text, holders};
use crate::port::chat::{PasteFault, SearchText};

/// A card of the account `[1; 32]` naming one node, as its text form.
pub(in crate::backend::chat) const CARD_TEXT: &str = "PIGEON://CARD/080G2081040G2081040G2081040G2081040G2081040G2081040G20806420M0000430Z8D50CK0090804920081040G2081040G2081040G2081040G2081040G2081040G2081";

#[test]
fn the_card_text_bounds_are_the_ones_the_qr_tests_of_the_shell_use() {
    // `model/shell/tests/qr.rs` draws a code of the longest text and may not name the library.
    assert_eq!(CARD_TEXT_PREFIX, "PIGEON://CARD/");
    assert_eq!(MAX_CARD_TEXT_BYTES, 1714);
}

#[test]
fn a_card_text_is_read_to_the_card_it_spells() {
    let card = card_of_text(CARD_TEXT).expect("a canonical card text");
    assert_eq!(card.account_bytes(), &[1; 32]);
    assert_eq!(card.node_addresses().count(), 1);
}

#[test]
fn the_text_a_person_copies_is_the_text_the_library_reads() {
    let card = card_of_text(CARD_TEXT).expect("a canonical card text");
    assert_eq!(card.to_text(), CARD_TEXT);
}

#[test]
fn a_text_without_the_card_prefix_is_not_a_card() {
    let hex = "02".to_owned() + &"00".repeat(33);
    for text in ["", "hello", "PIGEON://INVITE/080G", hex.as_str()] {
        assert_eq!(card_of_text(text).err(), Some(PasteFault::NotACard));
    }
}

#[test]
fn a_text_past_the_size_cap_is_too_large_even_with_the_wrong_prefix() {
    let past = "x".repeat(MAX_CARD_TEXT_INPUT_BYTES + 1);
    assert_eq!(card_of_text(&past).err(), Some(PasteFault::TooLarge));
    let at_the_cap = "x".repeat(MAX_CARD_TEXT_INPUT_BYTES);
    assert_eq!(card_of_text(&at_the_cap).err(), Some(PasteFault::NotACard));
}

#[test]
fn a_text_with_the_sign_of_a_full_username_goes_to_the_library_unchanged() {
    for text in [
        "ana#K7Q2-M9XD-3F6T-HW48",
        " Ana#k7q2m9xd3f6thw48\r\n",
        "#",
        "a#b#c",
        "ana #",
    ] {
        let typed = SearchText::new(text.to_owned());
        assert_eq!(asked_of(&typed), Asked::Full(text));
    }
}

#[test]
fn a_text_without_the_sign_is_a_username_with_no_spaces_around_it() {
    // A compatibility form of the sign separates nothing in the library.
    for (text, name) in [
        ("  ana \n", "ana"),
        ("a na", "a na"),
        ("ana\u{ff03}K7", "ana\u{ff03}K7"),
    ] {
        let typed = SearchText::new(text.to_owned());
        assert_eq!(asked_of(&typed), Asked::Name(name));
    }
}

#[test]
fn a_full_username_with_no_record_has_no_holder() {
    assert_eq!(holders(HandleLookup::NotFound), []);
    assert_eq!(holders(HandleLookup::Accounts(Vec::new())), []);
}
