// SPDX-License-Identifier: AGPL-3.0-only
//! The card reference takes a card id and nothing else.

use super::{CardRef, is_card_id};
use crate::test_probes::implements;

#[test]
fn the_macro_gives_the_id_it_was_written_with() {
    let card: CardRef = todo_card!("PS-1838");
    assert_eq!(card.id(), "PS-1838");
}

#[test]
fn the_macro_works_in_a_constant() {
    const CARD: CardRef = todo_card!("PS-52");
    assert_eq!(CARD.id(), "PS-52");
}

#[test]
fn a_prefix_and_digits_is_a_card_id() {
    assert!(is_card_id("PS-1"));
    assert!(is_card_id("PS-052"));
    assert!(is_card_id("PS-1838"));
}

#[test]
fn free_text_is_no_card_id() {
    assert!(!is_card_id("later"));
    assert!(!is_card_id(""));
}

#[test]
fn a_prefix_without_digits_is_no_card_id() {
    assert!(!is_card_id("PS-"));
    assert!(!is_card_id("PS"));
}

#[test]
fn a_letter_after_the_digits_is_no_card_id() {
    assert!(!is_card_id("PS-12a"));
    assert!(!is_card_id("PS-12 "));
    assert!(!is_card_id("PS-1.2"));
}

#[test]
fn another_prefix_is_no_card_id() {
    assert!(!is_card_id("ps-123"));
    assert!(!is_card_id("PX-123"));
    assert!(!is_card_id("PS_123"));
    assert!(!is_card_id(" PS-123"));
}

#[test]
fn two_references_to_one_card_are_equal() {
    assert_eq!(todo_card!("PS-7"), todo_card!("PS-7"));
    assert_ne!(todo_card!("PS-7"), todo_card!("PS-8"));
}

#[test]
fn a_reference_is_a_plain_value_a_prop_and_a_model_can_hold() {
    assert!(implements!(CardRef: Copy));
    assert!(implements!(CardRef: PartialEq));
    assert!(implements!(CardRef: std::fmt::Debug));
}
