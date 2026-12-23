// SPDX-License-Identifier: AGPL-3.0-only
//! The details of a contact and the comparison of the safety number. A
//! contact is verified only when the answer of the port says so.

use super::{moved, op, refused, reload, report};
use crate::model::shell::{
    AddFlow, AddPhase, Check, ContactProfile, Details, Main, Number, Op, PortAnswer, Refusal,
    Shell, ShellEffect, ShellEvent, UserEvent, Way,
};
use crate::port::chat::{ContactPage, NumberFault, Trust, TypedNumber};
use crate::port::doubles::chat::{added, contact, key, number};

fn user(event: UserEvent) -> ShellEvent {
    ShellEvent::User(event)
}

fn typed(text: &str) -> TypedNumber {
    TypedNumber::new(text.to_owned())
}

fn verified(answer: Result<Trust, NumberFault>) -> ShellEvent {
    verified_by(op(0), 1, answer)
}

/// The answer of the comparison `op` of the contact `account`.
fn verified_by(op: Op, account: u8, answer: Result<Trust, NumberFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Verified {
        op,
        account: key(account),
        answer,
    })
}

/// An open account with "Ada" (key 1), not verified.
fn open() -> Shell {
    let mut shell = Shell::new();
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::Started(Ok(report()))),
    );
    shell
}

/// The details of "Ada" with `number` and `check`.
fn details(number: Number, check: Check) -> Shell {
    Shell {
        main: Main::Contact(Details {
            account: key(1),
            number,
            check,
            ..Details::of(key(1))
        }),
        ..open()
    }
}

/// The card of "Ada" just added, with `check`.
fn added_card(check: Check) -> Shell {
    Shell {
        add: Some(AddFlow {
            way: Way::Username,
            phase: AddPhase::Added {
                added: added(1, "Ada"),
                check,
            },
        }),
        ..open()
    }
}

fn check_of(shell: &Shell) -> Check {
    match (&shell.add, &shell.main) {
        (
            Some(AddFlow {
                phase: AddPhase::Added { check, .. },
                ..
            }),
            _,
        ) => *check,
        (None, Main::Contact(details)) => details.check,
        other => panic!("no comparison in {other:?}"),
    }
}

#[test]
fn a_row_opens_the_details_of_its_contact_and_only_reads_its_profile() {
    let mut shell = open();
    let effect = moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    let ShellEffect::LoadContactProfile { op, .. } = effect else {
        panic!("no read of the profile in {effect:?}");
    };
    assert_eq!(
        shell.main,
        Main::Contact(Details {
            profile: ContactProfile::Loading(op),
            ..Details::of(key(1))
        })
    );
}

#[test]
fn a_row_the_list_does_not_hold_is_refused() {
    let mut shell = open();
    let event = user(UserEvent::ContactPressed(key(9)));
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
}

#[test]
fn home_leaves_the_details() {
    let mut shell = details(Number::Hidden, Check::Idle);
    moved(&mut shell, user(UserEvent::HomePressed));
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn a_list_without_the_contact_of_the_details_shows_the_home() {
    let mut shell = details(Number::Hidden, Check::Idle);
    let page = ContactPage {
        rows: vec![contact(2, "Bruno")],
        unreadable: 0,
        more: None,
    };
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::ContactsLoaded(Ok(page))),
    );
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn verify_in_the_details_computes_the_number_and_opens_the_form() {
    for start in [Number::Hidden, Number::Failed(NumberFault::Unclassified)] {
        let mut shell = details(start, Check::Idle);
        assert_eq!(
            moved(&mut shell, user(UserEvent::ComparePressed)),
            ShellEffect::LoadNumber {
                op: op(1),
                account: key(1)
            }
        );
        assert_eq!(
            shell.main,
            Main::Contact(Details {
                account: key(1),
                number: Number::Loading(op(1)),
                check: Check::Typing,
                ..Details::of(key(1))
            })
        );
    }
}

#[test]
fn verify_with_the_number_shown_computes_nothing() {
    let mut shell = details(Number::Shown(number()), Check::Done);
    assert_eq!(
        moved(&mut shell, user(UserEvent::ComparePressed)),
        ShellEffect::None
    );
    assert_eq!(check_of(&shell), Check::Typing);
}

#[test]
fn the_number_computed_is_shown_and_one_nobody_asked_for_is_refused() {
    let loaded = |answer| {
        ShellEvent::Port(PortAnswer::NumberLoaded {
            op: op(0),
            account: key(1),
            answer,
        })
    };
    let mut shell = details(Number::Loading(op(0)), Check::Typing);
    moved(&mut shell, loaded(Ok(number())));
    assert_eq!(
        shell.main,
        Main::Contact(Details {
            account: key(1),
            number: Number::Shown(number()),
            check: Check::Typing,
            ..Details::of(key(1))
        })
    );
    assert_eq!(
        refused(&mut shell, loaded(Ok(number()))),
        Refusal::Unexpected
    );
    let mut shell = details(Number::Loading(op(0)), Check::Typing);
    moved(&mut shell, loaded(Err(NumberFault::NotAContact)));
    assert!(matches!(
        shell.main,
        Main::Contact(Details {
            number: Number::Failed(NumberFault::NotAContact),
            ..
        })
    ));
}

#[test]
fn type_the_number_on_the_added_card_opens_the_form_with_no_call() {
    let mut shell = added_card(Check::Idle);
    assert_eq!(
        moved(&mut shell, user(UserEvent::ComparePressed)),
        ShellEffect::None
    );
    assert_eq!(check_of(&shell), Check::Typing);
}

#[test]
fn a_typed_number_is_compared_once() {
    for mut shell in [
        added_card(Check::Typing),
        details(Number::Shown(number()), Check::Typing),
        details(
            Number::Shown(number()),
            Check::Refused(NumberFault::Mismatch),
        ),
    ] {
        let event = user(UserEvent::NumberSubmitted(typed(" 12345 67890 ")));
        assert_eq!(
            moved(&mut shell, event.clone()),
            ShellEffect::Verify {
                op: op(1),
                account: key(1),
                typed: typed("12345 67890")
            }
        );
        assert_eq!(check_of(&shell), Check::Checking(op(1)));
        assert_eq!(refused(&mut shell, event), Refusal::Busy);
    }
}

#[test]
fn an_empty_number_is_refused_and_one_with_no_form_open_too() {
    let mut shell = added_card(Check::Typing);
    let empty = user(UserEvent::NumberSubmitted(typed("  ")));
    assert_eq!(refused(&mut shell, empty), Refusal::Empty);
    let mut shell = added_card(Check::Idle);
    let event = user(UserEvent::NumberSubmitted(typed("1")));
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
}

#[test]
fn the_trust_shown_after_a_comparison_is_the_one_the_answer_read_back() {
    for mut shell in [
        added_card(Check::Checking(op(0))),
        details(Number::Shown(number()), Check::Checking(op(0))),
    ] {
        let effect = moved(&mut shell, verified(Ok(Trust::Verified)));
        assert_eq!(effect, reload(&shell));
        assert_eq!(check_of(&shell), Check::Done);
        assert_eq!(
            shell.row(key(1)).map(|row| row.trust),
            Some(Trust::Verified)
        );
    }
    let mut shell = added_card(Check::Checking(op(0)));
    moved(&mut shell, verified(Ok(Trust::Verified)));
    let Some(AddFlow {
        phase: AddPhase::Added { added, .. },
        ..
    }) = shell.add
    else {
        panic!("the card is gone");
    };
    assert_eq!(added.contact.trust, Trust::Verified);
}

#[test]
fn a_comparison_the_library_did_not_record_as_verified_shows_no_verified() {
    let mut shell = added_card(Check::Checking(op(0)));
    moved(&mut shell, verified(Ok(Trust::NotVerified)));
    assert_eq!(check_of(&shell), Check::Done);
    assert_eq!(
        shell.row(key(1)).map(|row| row.trust),
        Some(Trust::NotVerified)
    );
}

#[test]
fn a_refused_comparison_keeps_its_fault_and_changes_no_trust() {
    for fault in [
        NumberFault::Mismatch,
        NumberFault::NotAContact,
        NumberFault::Retry,
        NumberFault::NotChanged,
        NumberFault::Closed,
        NumberFault::Unclassified,
    ] {
        let mut shell = added_card(Check::Checking(op(0)));
        assert_eq!(moved(&mut shell, verified(Err(fault))), ShellEffect::None);
        assert_eq!(check_of(&shell), Check::Refused(fault));
        assert_eq!(
            shell.row(key(1)).map(|row| row.trust),
            Some(Trust::NotVerified)
        );
    }
}

#[test]
fn not_now_closes_the_form_and_does_nothing_while_it_compares() {
    let mut shell = added_card(Check::Typing);
    moved(&mut shell, user(UserEvent::CompareCancelled));
    assert_eq!(check_of(&shell), Check::Idle);
    let mut shell = added_card(Check::Checking(op(0)));
    assert_eq!(
        refused(&mut shell, user(UserEvent::CompareCancelled)),
        Refusal::Busy
    );
}

#[test]
fn a_late_comparison_reads_the_list_again_and_a_late_refusal_is_refused() {
    let mut shell = open();
    let effect = moved(&mut shell, verified(Ok(Trust::Verified)));
    assert_eq!(effect, reload(&shell));
    let mut shell = open();
    assert_eq!(
        refused(&mut shell, verified(Err(NumberFault::Mismatch))),
        Refusal::Unexpected
    );
}

#[test]
fn compare_with_nothing_to_compare_is_refused() {
    let mut shell = open();
    assert_eq!(
        refused(&mut shell, user(UserEvent::ComparePressed)),
        Refusal::Unexpected
    );
}

/// The comparison of "Ada" in the details, whatever else is drawn over them.
fn details_check(shell: &Shell) -> Check {
    match &shell.main {
        Main::Contact(details) => details.check,
        other @ (Main::Home | Main::Conversation(_) | Main::Requests(_)) => {
            panic!("no details in {other:?}")
        }
    }
}

/// The comparison of the contact on the card just added.
fn card_check(shell: &Shell) -> Check {
    match &shell.add {
        Some(AddFlow {
            phase: AddPhase::Added { check, .. },
            ..
        }) => *check,
        other => panic!("no added card in {other:?}"),
    }
}

/// The add dialog over the details of "Ada" that compare, at `phase`.
fn dialog_over_checking_details(phase: AddPhase) -> Shell {
    Shell {
        add: Some(AddFlow {
            way: Way::Username,
            phase,
        }),
        ..details(Number::Shown(number()), Check::Checking(op(0)))
    }
}

/// The details of "Ada" end the comparison on `answer` while the add dialog
/// is open over them: the check ends as `ended` and the dialog stays.
#[track_caller]
fn details_under_the_dialog_end_on(answer: Result<Trust, NumberFault>, ended: Check) -> Shell {
    let mut shell = dialog_over_checking_details(AddPhase::Idle);
    moved(&mut shell, verified_by(op(0), 1, answer));
    assert_eq!(details_check(&shell), ended);
    assert!(shell.add.is_some(), "the dialog stays open");
    shell
}

#[test]
fn a_match_reaches_the_details_under_the_add_dialog_and_reads_the_list_again() {
    let shell = details_under_the_dialog_end_on(Ok(Trust::Verified), Check::Done);
    assert_eq!(
        shell.row(key(1)).map(|row| row.trust),
        Some(Trust::Verified)
    );
    assert!(shell.contacts.loading);
}

#[test]
fn a_mismatch_reaches_the_details_under_the_add_dialog() {
    let fault = NumberFault::Mismatch;
    let shell = details_under_the_dialog_end_on(Err(fault), Check::Refused(fault));
    assert_eq!(
        shell.row(key(1)).map(|row| row.trust),
        Some(Trust::NotVerified)
    );
}

#[test]
fn a_failed_comparison_reaches_the_details_under_the_add_dialog() {
    let fault = NumberFault::Unclassified;
    details_under_the_dialog_end_on(Err(fault), Check::Refused(fault));
}

#[test]
fn the_answer_of_a_comparison_reaches_the_details_under_a_card_just_added() {
    let mut shell = dialog_over_checking_details(AddPhase::Added {
        added: added(2, "Bo"),
        check: Check::Idle,
    });
    moved(&mut shell, verified_by(op(0), 1, Ok(Trust::Verified)));
    assert_eq!(details_check(&shell), Check::Done);
    assert_eq!(card_check(&shell), Check::Idle);
}

#[test]
fn two_comparisons_at_once_each_take_their_own_answer() {
    let mut shell = dialog_over_checking_details(AddPhase::Added {
        added: added(2, "Bo"),
        check: Check::Checking(op(1)),
    });
    moved(
        &mut shell,
        verified_by(op(1), 2, Err(NumberFault::Mismatch)),
    );
    assert_eq!(card_check(&shell), Check::Refused(NumberFault::Mismatch));
    assert_eq!(details_check(&shell), Check::Checking(op(0)));
    moved(&mut shell, verified_by(op(0), 1, Ok(Trust::Verified)));
    assert_eq!(details_check(&shell), Check::Done);
    assert_eq!(card_check(&shell), Check::Refused(NumberFault::Mismatch));
}

#[test]
fn the_answer_of_an_older_comparison_never_ends_the_one_that_waits() {
    let mut shell = details(Number::Shown(number()), Check::Checking(op(5)));
    assert_eq!(
        refused(
            &mut shell,
            verified_by(op(4), 1, Err(NumberFault::Mismatch))
        ),
        Refusal::Unexpected
    );
    assert_eq!(details_check(&shell), Check::Checking(op(5)));
    // An older match still brings a trust that changed, and ends nothing.
    let effect = moved(&mut shell, verified_by(op(4), 1, Ok(Trust::Verified)));
    assert_eq!(effect, reload(&shell));
    assert_eq!(details_check(&shell), Check::Checking(op(5)));
}

#[test]
fn the_number_of_an_older_read_never_lands_in_the_details_that_wait_for_another() {
    let mut shell = details(Number::Loading(op(5)), Check::Typing);
    let older = ShellEvent::Port(PortAnswer::NumberLoaded {
        op: op(4),
        account: key(1),
        answer: Ok(number()),
    });
    assert_eq!(refused(&mut shell, older), Refusal::Unexpected);
    assert!(matches!(
        shell.main,
        Main::Contact(Details {
            number: Number::Loading(at),
            ..
        }) if at == op(5)
    ));
}
