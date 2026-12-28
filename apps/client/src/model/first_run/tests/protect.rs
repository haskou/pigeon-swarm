// SPDX-License-Identifier: AGPL-3.0-only
//! Protect this device: the password.

use super::{
    CHARACTER_SEVEN, NODE, PROTECT_REFUSALS, flow, flow_with, form, moved, node_form, refused,
    take_node, with_node,
};
use crate::model::first_run::strings::protect;
use crate::model::first_run::{
    Effect, Event, NodeFor, NodeStep, Protect, ProtectEvent, ProtectForm, ProtectNotice, Refusal,
    Reveal, RevealField, SeedGate, Session, Stage,
};
use crate::port::first_run::{LowerTierChoice, MemorySize, ProtectRefusal, Tier};
use crate::port::password::BrokenRule;
use crate::secret::{PasswordRefusal, PasswordVerdict};

/// The protect stage with `form`.
const fn editing(form: ProtectForm) -> Stage {
    Stage::Protect(Protect::Editing(form))
}

/// The form after the key store could not answer, with the question open or
/// not.
fn store_cannot_answer(dialog: bool) -> ProtectForm {
    ProtectForm {
        dialog,
        ..form(Some(ProtectNotice::Refused(
            ProtectRefusal::KeyStoreTemporary,
        )))
    }
}

/// Every event a person can cause on the protect step.
const PERSON_EVENTS: [ProtectEvent; 10] = [
    ProtectEvent::BackPressed,
    ProtectEvent::RevealToggled(RevealField::Password),
    ProtectEvent::RevealToggled(RevealField::Repeat),
    ProtectEvent::Submitted(PasswordVerdict::Ready),
    ProtectEvent::Submitted(PasswordVerdict::EdgeSpace),
    ProtectEvent::Submitted(PasswordVerdict::Mismatch),
    ProtectEvent::Submitted(PasswordVerdict::Breaks(BrokenRule::TooShort)),
    ProtectEvent::LowerTierAsked,
    ProtectEvent::LowerTierConfirmed,
    ProtectEvent::LowerTierCancelled,
];

#[test]
fn back_is_the_node_step_with_the_node_of_the_session() {
    let mut flow = flow_with(editing(form(None)), with_node());
    let effect = moved(&mut flow, Event::Protect(ProtectEvent::BackPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form(NODE, None),
            purpose: NodeFor::NewAccount,
        })
    );
}

#[test]
fn show_and_hide_switch_one_field_and_leave_the_other() {
    let mut flow = flow(editing(form(None)));
    let toggle = |field| Event::Protect(ProtectEvent::RevealToggled(field));
    assert_eq!(
        moved(&mut flow, toggle(RevealField::Password)),
        Effect::None
    );
    let shown = |password, repeat| {
        editing(ProtectForm {
            reveal: Reveal { password, repeat },
            ..form(None)
        })
    };
    assert_eq!(flow.stage(), &shown(true, false));
    moved(&mut flow, toggle(RevealField::Repeat));
    assert_eq!(flow.stage(), &shown(true, true));
    moved(&mut flow, toggle(RevealField::Password));
    assert_eq!(flow.stage(), &shown(false, true));
    moved(&mut flow, toggle(RevealField::Repeat));
    assert_eq!(flow.stage(), &shown(false, false));
}

#[test]
fn show_and_hide_keep_the_notice_of_the_form() {
    let mut flow = flow(editing(form(Some(ProtectNotice::NotSent(
        PasswordRefusal::Mismatch,
    )))));
    moved(
        &mut flow,
        Event::Protect(ProtectEvent::RevealToggled(RevealField::Password)),
    );
    let Stage::Protect(Protect::Editing(form)) = flow.stage() else {
        panic!("the form stays");
    };
    assert_eq!(
        form.notice,
        Some(ProtectNotice::NotSent(PasswordRefusal::Mismatch))
    );
}

#[test]
fn a_password_that_is_ready_is_sent_for_its_check() {
    let mut flow = flow(editing(form(None)));
    let effect = moved(
        &mut flow,
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
    );
    assert_eq!(
        effect,
        Effect::SetPassword(LowerTierChoice::FollowSelection)
    );
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Checking));
}

#[test]
fn the_check_carries_the_choice_of_the_session() {
    let session = Session::new().lower_tier_set(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer);
    let mut flow = flow_with(editing(form(None)), session);
    let effect = moved(
        &mut flow,
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
    );
    assert_eq!(
        effect,
        Effect::SetPassword(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
    );
}

#[test]
fn two_different_passwords_are_not_sent_and_the_form_says_so() {
    let revealed = ProtectForm {
        reveal: Reveal {
            password: true,
            repeat: true,
        },
        ..form(None)
    };
    let mut flow = flow(editing(revealed));
    let effect = moved(
        &mut flow,
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Mismatch)),
    );
    assert_eq!(effect, Effect::None);
    // The form stays, and both fields are masked again.
    assert_eq!(
        flow.stage(),
        &editing(form(Some(ProtectNotice::NotSent(
            PasswordRefusal::Mismatch
        ))))
    );
}

#[test]
fn a_password_that_breaks_a_rule_is_not_sent_and_the_masked_form_says_which() {
    for rule in [
        BrokenRule::TooShort,
        BrokenRule::Character(CHARACTER_SEVEN),
        BrokenRule::Refused,
    ] {
        let mut flow = flow(editing(ProtectForm {
            reveal: Reveal {
                password: true,
                repeat: true,
            },
            ..form(None)
        }));
        let submit = Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Breaks(rule)));
        assert_eq!(moved(&mut flow, submit), Effect::None);
        let notice = ProtectNotice::NotSent(PasswordRefusal::Breaks(rule));
        assert_eq!(flow.stage(), &editing(form(Some(notice))));
        // The words are those of the same refusal of the backend.
        let refused = ProtectNotice::Refused(rule.refusal());
        assert_eq!(protect::notice(notice), protect::notice(refused));
    }
}

#[test]
fn a_space_at_an_end_is_warned_about_once_and_not_sent() {
    let mut flow = flow(editing(form(None)));
    let effect = moved(
        &mut flow,
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::EdgeSpace)),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &editing(form(Some(ProtectNotice::NotSent(
            PasswordRefusal::EdgeSpace
        ))))
    );
    assert!(flow.session().edge_space_warned());
}

#[test]
fn after_the_warning_a_space_at_an_end_is_taken_as_typed() {
    let mut flow = flow(editing(form(None)));
    let submit = || Event::Protect(ProtectEvent::Submitted(PasswordVerdict::EdgeSpace));
    assert_eq!(moved(&mut flow, submit()), Effect::None);
    assert_eq!(
        moved(&mut flow, submit()),
        Effect::SetPassword(LowerTierChoice::FollowSelection)
    );
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Checking));
}

#[test]
fn an_answer_of_the_check_nobody_waits_for_is_refused() {
    for answer in [Ok(()), Err(ProtectRefusal::Unclassified)] {
        let mut flow = flow(editing(form(None)));
        assert_eq!(
            refused(&mut flow, Event::Protect(ProtectEvent::PasswordSet(answer))),
            Refusal::Unexpected
        );
    }
}

#[test]
fn a_password_that_passed_leads_to_the_seed_gate() {
    let mut flow = flow(Stage::Protect(Protect::Checking));
    let effect = moved(&mut flow, Event::Protect(ProtectEvent::PasswordSet(Ok(()))));
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::SeedGate(SeedGate::Idle { fault: None })
    );
}

#[test]
fn every_refusal_of_the_check_is_shown_on_a_new_form() {
    for refusal in PROTECT_REFUSALS {
        let mut flow = flow(Stage::Protect(Protect::Checking));
        let effect = moved(
            &mut flow,
            Event::Protect(ProtectEvent::PasswordSet(Err(refusal))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(
            flow.stage(),
            &editing(form(Some(ProtectNotice::Refused(refusal))))
        );
    }
}

#[test]
fn a_press_waits_while_the_password_is_checked() {
    for press in PERSON_EVENTS {
        let mut flow = flow(Stage::Protect(Protect::Checking));
        assert_eq!(refused(&mut flow, Event::Protect(press)), Refusal::Busy);
    }
}

#[test]
fn the_lower_level_is_offered_only_after_a_key_store_that_cannot_answer() {
    let mut notices = vec![
        None,
        Some(ProtectNotice::NotSent(PasswordRefusal::Mismatch)),
        Some(ProtectNotice::NotSent(PasswordRefusal::EdgeSpace)),
        Some(ProtectNotice::NotSent(PasswordRefusal::Breaks(
            BrokenRule::TooShort,
        ))),
    ];
    for refusal in PROTECT_REFUSALS {
        if refusal != ProtectRefusal::KeyStoreTemporary {
            notices.push(Some(ProtectNotice::Refused(refusal)));
        }
    }
    for notice in notices {
        for event in [
            ProtectEvent::LowerTierAsked,
            ProtectEvent::LowerTierConfirmed,
            ProtectEvent::LowerTierCancelled,
        ] {
            // Not even a form that claims an open question takes it.
            for dialog in [false, true] {
                let mut flow = flow(editing(ProtectForm {
                    dialog,
                    ..form(notice)
                }));
                assert_eq!(
                    refused(&mut flow, Event::Protect(event)),
                    Refusal::Unexpected
                );
            }
        }
    }
}

#[test]
fn asking_for_the_lower_level_opens_the_question_and_chooses_nothing() {
    let mut flow = flow(editing(store_cannot_answer(false)));
    let effect = moved(&mut flow, Event::Protect(ProtectEvent::LowerTierAsked));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &editing(store_cannot_answer(true)));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::FollowSelection
    );
}

#[test]
fn the_question_cannot_be_opened_twice_or_answered_while_closed() {
    let mut open = flow(editing(store_cannot_answer(true)));
    assert_eq!(
        refused(&mut open, Event::Protect(ProtectEvent::LowerTierAsked)),
        Refusal::Unexpected
    );
    for answer in [
        ProtectEvent::LowerTierConfirmed,
        ProtectEvent::LowerTierCancelled,
    ] {
        let mut closed = flow(editing(store_cannot_answer(false)));
        assert_eq!(
            refused(&mut closed, Event::Protect(answer)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn cancelling_the_question_closes_it_and_chooses_nothing() {
    let mut flow = flow(editing(store_cannot_answer(true)));
    let effect = moved(&mut flow, Event::Protect(ProtectEvent::LowerTierCancelled));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &editing(store_cannot_answer(false)));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::FollowSelection
    );
}

#[test]
fn confirming_the_question_is_what_chooses_the_lower_level() {
    let mut flow = flow(editing(store_cannot_answer(true)));
    let effect = moved(&mut flow, Event::Protect(ProtectEvent::LowerTierConfirmed));
    // Nothing is sent: the person types the password again.
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &editing(store_cannot_answer(false)));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
    let effect = moved(
        &mut flow,
        Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
    );
    assert_eq!(
        effect,
        Effect::SetPassword(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
    );
}

#[test]
fn an_offered_level_opens_the_form_and_is_kept_for_the_chip() {
    for tier in [Tier::Hardware, Tier::SystemLogin, Tier::PasswordOnly] {
        let mut flow = flow(Stage::Protect(Protect::Reading));
        let effect = moved(&mut flow, Event::Protect(ProtectEvent::OfferRead(Ok(tier))));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &editing(form(None)));
        assert_eq!(flow.session().offered_tier(), Some(tier));
    }
}

#[test]
fn the_place_of_a_refused_character_is_kept_out_of_every_debug_print() {
    let refusal = ProtectRefusal::PasswordCharacter(CHARACTER_SEVEN);
    let printed = format!("{refusal:?} {:?}", ProtectNotice::Refused(refusal));
    assert!(!printed.contains('7'), "{printed}");
    assert!(printed.contains("CharacterPlace(..)"), "{printed}");
}

#[test]
fn a_key_store_refusal_at_the_check_drops_the_level_that_was_offered() {
    for refusal in [
        ProtectRefusal::KeyStoreTemporary,
        ProtectRefusal::KeyStoreLost,
    ] {
        let mut flow = flow_with(
            Stage::Protect(Protect::Checking),
            with_node().offered_tier_set(Tier::SystemLogin),
        );
        moved(
            &mut flow,
            Event::Protect(ProtectEvent::PasswordSet(Err(refusal))),
        );
        assert_eq!(flow.session().offered_tier(), None, "{refusal:?}");
    }
    // A refusal that says nothing about the store keeps the offer.
    let mut flow = flow_with(
        Stage::Protect(Protect::Checking),
        with_node().offered_tier_set(Tier::SystemLogin),
    );
    moved(
        &mut flow,
        Event::Protect(ProtectEvent::PasswordSet(Err(
            ProtectRefusal::PasswordTooShort,
        ))),
    );
    assert_eq!(flow.session().offered_tier(), Some(Tier::SystemLogin));
}

#[test]
fn confirming_the_lower_level_drops_the_level_that_was_offered() {
    let mut flow = flow_with(
        editing(store_cannot_answer(true)),
        with_node().offered_tier_set(Tier::SystemLogin),
    );
    moved(&mut flow, Event::Protect(ProtectEvent::LowerTierConfirmed));
    assert_eq!(flow.session().offered_tier(), None);
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer
    );
}

#[test]
fn a_key_store_that_cannot_answer_opens_the_form_with_its_notice_and_no_level() {
    let mut flow = flow(Stage::Protect(Protect::Reading));
    let effect = moved(
        &mut flow,
        Event::Protect(ProtectEvent::OfferRead(Err(
            ProtectRefusal::KeyStoreTemporary,
        ))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &editing(store_cannot_answer(false)));
    assert_eq!(flow.session().offered_tier(), None);
    // It only offers the lower level: nothing is lowered by the answer.
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::FollowSelection
    );
}

#[test]
fn after_a_creation_without_memory_the_next_submit_is_the_retry_and_no_try_anyway_exists() {
    let notices = [
        ProtectNotice::Refused(ProtectRefusal::MemoryShort {
            needed: MemorySize::bytes(1_500_000_000),
            available: MemorySize::bytes(250_000_000),
        }),
        ProtectNotice::Refused(ProtectRefusal::AllocFailed),
    ];
    for notice in notices {
        assert!(notice.asks_for_the_password_again());
        assert!(!form(Some(notice)).offers_lower_tier());
        // Retry is the ordinary submit: the password goes to the check again.
        let mut retry = flow(editing(form(Some(notice))));
        let effect = moved(
            &mut retry,
            Event::Protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
        );
        assert_eq!(
            effect,
            Effect::SetPassword(LowerTierChoice::FollowSelection)
        );
        assert_eq!(retry.stage(), &Stage::Protect(Protect::Checking));
        // Back leaves the step as it always does.
        let mut back = flow_with(editing(form(Some(notice))), with_node());
        moved(&mut back, Event::Protect(ProtectEvent::BackPressed));
        assert!(matches!(back.stage(), Stage::Node(_)));
        // Nothing lowers the protection or tries anyway.
        for event in [
            ProtectEvent::LowerTierAsked,
            ProtectEvent::LowerTierConfirmed,
            ProtectEvent::LowerTierCancelled,
        ] {
            let mut flow = flow(editing(form(Some(notice))));
            assert_eq!(
                refused(&mut flow, Event::Protect(event)),
                Refusal::Unexpected
            );
        }
    }
    for notice in [
        ProtectNotice::NotSent(PasswordRefusal::Mismatch),
        ProtectNotice::NotSent(PasswordRefusal::EdgeSpace),
        ProtectNotice::NotSent(PasswordRefusal::Breaks(BrokenRule::TooShort)),
        ProtectNotice::Refused(ProtectRefusal::PasswordTooShort),
        ProtectNotice::Refused(ProtectRefusal::PasswordRefused),
    ] {
        assert!(!notice.asks_for_the_password_again(), "{notice:?}");
    }
}

#[test]
fn every_refusal_of_the_offer_is_shown_as_its_notice() {
    for refusal in PROTECT_REFUSALS {
        let mut flow = flow(Stage::Protect(Protect::Reading));
        moved(
            &mut flow,
            Event::Protect(ProtectEvent::OfferRead(Err(refusal))),
        );
        assert_eq!(
            flow.stage(),
            &editing(form(Some(ProtectNotice::Refused(refusal))))
        );
    }
}

#[test]
fn a_press_waits_while_the_offer_is_read() {
    for press in PERSON_EVENTS {
        let mut flow = flow(Stage::Protect(Protect::Reading));
        assert_eq!(refused(&mut flow, Event::Protect(press)), Refusal::Busy);
    }
    let mut flow = flow(Stage::Protect(Protect::Reading));
    assert_eq!(
        refused(&mut flow, Event::Protect(ProtectEvent::PasswordSet(Ok(())))),
        Refusal::Busy
    );
}

#[test]
fn an_offer_that_nobody_waits_for_is_refused() {
    let offer = Event::Protect(ProtectEvent::OfferRead(Ok(Tier::PasswordOnly)));
    let mut typing = flow(editing(form(None)));
    assert_eq!(refused(&mut typing, offer.clone()), Refusal::Unexpected);
    assert_eq!(typing.session().offered_tier(), None);
    let mut checking = flow(Stage::Protect(Protect::Checking));
    assert_eq!(refused(&mut checking, offer), Refusal::Busy);
    assert_eq!(checking.session().offered_tier(), None);
}

#[test]
fn a_new_protect_step_forgets_the_level_of_the_last_one() {
    let mut flow = flow_with(
        Stage::Node(NodeStep {
            form: node_form(NODE, None),
            purpose: NodeFor::NewAccount,
        }),
        with_node().offered_tier_set(Tier::SystemLogin),
    );
    take_node(&mut flow, NODE);
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Reading));
    assert_eq!(flow.session().offered_tier(), None);
}
