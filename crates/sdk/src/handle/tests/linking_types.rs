// SPDX-License-Identifier: AGPL-3.0-only
//! The inputs and the ids of the linking commands: what is refused when it is made, before it is
//! queued, and the one rule of the ids.

use crate::{
    error::SdkError,
    handle::{
        CheckCodeText, CheckCodeTextError, GatePassword, GatePasswordError, HandleError,
        LinkingCodeText, LinkingCodeTextError,
        linking::{OfferId, offers::Offers},
    },
    linking::{LinkingError, test_support::ScriptedNode},
    linking_code::MAX_CODE_INPUT_BYTES,
};

#[test]
fn a_code_text_of_the_cap_is_taken_and_one_byte_more_is_refused() {
    assert!(LinkingCodeText::new("c".repeat(MAX_CODE_INPUT_BYTES)).is_ok());
    assert_eq!(
        LinkingCodeText::new("c".repeat(MAX_CODE_INPUT_BYTES + 1)).err(),
        Some(LinkingCodeTextError::TooLong)
    );
}

#[test]
fn a_check_code_text_of_the_cap_is_taken_and_one_byte_more_is_refused() {
    assert!(CheckCodeText::new("c".repeat(MAX_CODE_INPUT_BYTES)).is_ok());
    assert_eq!(
        CheckCodeText::new("c".repeat(MAX_CODE_INPUT_BYTES + 1)).err(),
        Some(CheckCodeTextError::TooLong)
    );
}

#[test]
fn a_gate_password_is_refused_by_the_rules_of_an_unlock_password_and_kept_as_typed() {
    assert_eq!(GatePassword::new("").err(), Some(GatePasswordError::Empty));
    assert_eq!(
        GatePassword::new(&"p".repeat(1 << 20)).err(),
        Some(GatePasswordError::TooLong)
    );

    let typed = "a password é";
    let password = GatePassword::new(typed).unwrap();

    assert_eq!(password.as_bytes(), typed.as_bytes());
    assert_eq!(
        password.capacity(),
        typed.len(),
        "a buffer of the exact size: no spare room keeps a copy"
    );
}

#[test]
fn the_ids_start_at_one_and_grow_by_one() {
    let mut offers = Offers::<ScriptedNode>::new(0);

    let first = offers.begin(false).unwrap();
    let second = offers.begin(false).unwrap();

    assert_eq!(first, OfferId::first(0));
    assert_eq!(first.next(), Some(second));
}

#[test]
fn the_last_id_is_given_once_and_the_next_offer_is_refused_not_wrapped() {
    let mut offers = Offers::<ScriptedNode>::at_the_last_id(0);

    assert_eq!(offers.begin(false).unwrap(), OfferId::last(0));
    assert!(matches!(offers.begin(false), Err(HandleError::OfferLimit)));
    assert!(
        matches!(offers.begin(false), Err(HandleError::OfferLimit)),
        "it stays refused: the numbers never wrap to an id that was used"
    );
}

#[test]
fn an_unknown_id_touches_nothing_and_an_id_is_compared_before_a_slot_is_taken() {
    let mut offers = Offers::<ScriptedNode>::new(0);
    let id = offers.begin(false).unwrap();

    assert!(matches!(
        offers.take_confirmed(id),
        Err(HandleError::UnknownOffer)
    ));
    assert!(matches!(
        offers.holds_sent(id),
        Err(HandleError::UnknownOffer)
    ));
    offers.mark_sent(id);
    assert!(offers.holds_sent(id).is_ok());
}

#[test]
fn a_live_or_sent_offer_refuses_the_next_and_a_linking_that_is_over_frees_the_slot() {
    let mut offers = Offers::<ScriptedNode>::new(0);
    let id = offers.begin(false).unwrap();
    offers.mark_sent(id);

    assert!(matches!(
        offers.begin(true),
        Err(HandleError::Sdk(SdkError::Linking(
            LinkingError::LinkingInProgress
        )))
    ));
    assert!(
        offers.begin(false).is_ok(),
        "the linking of the sent offer is over"
    );
    assert!(
        matches!(offers.holds_sent(id), Err(HandleError::UnknownOffer)),
        "and the sent offer is forgotten"
    );
}
