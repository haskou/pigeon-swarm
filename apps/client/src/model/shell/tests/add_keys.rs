// SPDX-License-Identifier: AGPL-3.0-only
//! An add that is refused because the keys of the account changed, when no
//! message request of the person waits: the number is compared on the card of the
//! add. A match adds nobody, and each press of "Add" makes one add.

use super::{moved, port, refused, user};
use crate::model::shell::{
    AddFlow, AddKeys, AddPhase, AddStep, Check, Number, Op, PortAnswer, Refusal, Shell,
    ShellEffect, ShellEvent, UserEvent, Way,
};
use crate::port::chat::{AddFault, NumberFault, SearchText, Trust, TypedNumber};
use crate::port::doubles::chat::{added, card_found, found, key, number};

/// The add flow with Marta chosen, by her username and by her card, before the
/// add.
fn asking() -> [Shell; 2] {
    let by_name = AddPhase::Chosen {
        typed: SearchText::new("marta".to_owned()),
        found: vec![found(11, "marta")],
        chosen: found(11, "marta"),
        step: AddStep::Preview,
    };
    let by_card = AddPhase::CardRead {
        card: card_found(11),
        step: AddStep::Preview,
    };
    [(Way::Username, by_name), (Way::Card, by_card)].map(|(way, phase)| {
        let mut shell = super::requests::holding(Vec::new());
        shell.add = Some(AddFlow::at(way, phase));
        shell
    })
}

/// The effect of the add `op` of Marta on the way of `shell`.
fn add_of(shell: &Shell, op: Op) -> ShellEffect {
    let account = key(11);
    match shell.add.as_ref().map(|flow| flow.way) {
        Some(Way::Username) => ShellEffect::AddFound { op, account },
        Some(Way::Card) => ShellEffect::AddCard { op, account },
        None => panic!("the flow is closed"),
    }
}

/// Presses "Add this contact", which makes one add, and answers it with `fault`.
#[track_caller]
fn add_refused(shell: &mut Shell, fault: AddFault) -> ShellEffect {
    let op = add_pressed(shell);
    let answer = Err(fault);
    moved(shell, port(PortAnswer::Added { op, answer }))
}

/// Presses "Add this contact"; the operation of the one add that it makes.
#[track_caller]
fn add_pressed(shell: &mut Shell) -> Op {
    let effect = moved(shell, user(UserEvent::AddConfirmed));
    let (ShellEffect::AddFound { op, .. } | ShellEffect::AddCard { op, .. }) = effect else {
        panic!("no add: {effect:?}");
    };
    assert_eq!(effect, add_of(shell, op));
    // A double press makes no second one.
    assert_eq!(refused(shell, user(UserEvent::AddConfirmed)), Refusal::Busy);
    op
}

/// Marta after an add that was refused until her number is compared.
fn to_compare() -> [Shell; 2] {
    asking().map(|mut shell| {
        add_refused(&mut shell, AddFault::KeysToCompare);
        shell
    })
}

/// Opens the comparison; the operation that computes the number.
#[track_caller]
fn compare_opened(shell: &mut Shell) -> Op {
    let effect = moved(shell, user(UserEvent::ComparePressed));
    let ShellEffect::LoadNumber { op, account } = effect else {
        panic!("the number is not computed: {effect:?}");
    };
    assert_eq!(account, key(11));
    op
}

/// The number of the operation `op` came with `answer`.
fn number_came(op: Op, answer: Result<(), NumberFault>) -> ShellEvent {
    port(PortAnswer::NumberLoaded {
        op,
        account: key(11),
        answer: answer.map(|()| number()),
    })
}

/// Types a number that the library answers with `answer`.
#[track_caller]
fn typed(shell: &mut Shell, answer: Result<Trust, NumberFault>) -> ShellEffect {
    let typed = TypedNumber::new("12345 67890".to_owned());
    let effect = moved(shell, user(UserEvent::NumberSubmitted(typed)));
    let ShellEffect::Verify { op, account, .. } = effect else {
        panic!("nothing is compared: {effect:?}");
    };
    assert_eq!(account, key(11));
    moved(
        shell,
        port(PortAnswer::Verified {
            op,
            account,
            answer,
        }),
    )
}

/// The step of the add on the card.
#[track_caller]
fn step(shell: &Shell) -> AddStep {
    let flow = shell.add.as_ref().expect("the flow is open");
    flow.phase.step().expect("an account on the card").clone()
}

fn keys(shell: &Shell) -> Option<AddKeys> {
    shell.add.as_ref().and_then(AddFlow::keys)
}

/// The comparison of `shell` with a number that matched.
#[track_caller]
fn matched(shell: &mut Shell) {
    let op = compare_opened(shell);
    moved(shell, number_came(op, Ok(())));
    typed(shell, Ok(Trust::NotVerified));
}

#[test]
fn a_refused_add_goes_on_after_the_number_matched_with_one_add_for_each_press() {
    for mut shell in asking() {
        assert_eq!(keys(&shell), None);
        add_refused(&mut shell, AddFault::KeysToCompare);
        assert_eq!(step(&shell), AddStep::Refused(AddFault::KeysToCompare));
        assert_eq!(keys(&shell), Some(AddKeys::Changed));
        // The same add would be refused again: it is not taken.
        assert_eq!(
            refused(&mut shell, user(UserEvent::AddConfirmed)),
            Refusal::Unexpected
        );
        let op = compare_opened(&mut shell);
        moved(&mut shell, number_came(op, Ok(())));
        assert_eq!(
            step(&shell),
            AddStep::Comparing {
                number: Number::Shown(number()),
                check: Check::Typing,
            }
        );
        // A wrong number: still not added, still marked, and the add is not back.
        assert_eq!(
            typed(&mut shell, Err(NumberFault::Mismatch)),
            ShellEffect::None
        );
        assert_eq!(keys(&shell), Some(AddKeys::Changed));
        assert_eq!(
            refused(&mut shell, user(UserEvent::AddConfirmed)),
            Refusal::Unexpected
        );
        // The right one: nobody is added, and no add was asked for.
        let effect = typed(&mut shell, Ok(Trust::Verified));
        assert!(
            matches!(effect, ShellEffect::LoadContacts { .. }),
            "{effect:?}"
        );
        assert_eq!(step(&shell), AddStep::Preview);
        assert_eq!(keys(&shell), Some(AddKeys::Compared));
        assert!(!shell.holds(key(11)));
        // One press, one add, of the same account in the same way.
        let op = add_pressed(&mut shell);
        assert_eq!(keys(&shell), Some(AddKeys::Compared));
        let answer = Ok(added(11, "Marta").into());
        moved(&mut shell, port(PortAnswer::Added { op, answer }));
        let flow = shell.add.as_ref().expect("the card of the new contact");
        assert!(matches!(flow.phase, AddPhase::Added { .. }));
        assert_eq!(flow.keys(), None);
    }
}

#[test]
fn keys_that_changed_once_more_are_compared_once_more() {
    for mut shell in to_compare() {
        matched(&mut shell);
        add_refused(&mut shell, AddFault::KeysToCompare);
        assert_eq!(step(&shell), AddStep::Refused(AddFault::KeysToCompare));
        assert_eq!(keys(&shell), Some(AddKeys::Changed));
        assert_eq!(
            refused(&mut shell, user(UserEvent::AddConfirmed)),
            Refusal::Unexpected
        );
    }
    // The control: another refusal after the match keeps it, and the add can be
    // pressed again.
    for mut shell in to_compare() {
        matched(&mut shell);
        add_refused(&mut shell, AddFault::Unreachable);
        assert_eq!(keys(&shell), Some(AddKeys::Compared));
        add_pressed(&mut shell);
    }
}

#[test]
fn an_account_the_library_does_not_name_is_not_compared_and_not_added_again() {
    for mut shell in asking() {
        add_refused(&mut shell, AddFault::KeysChanged);
        assert_eq!(keys(&shell), Some(AddKeys::Changed));
        for press in [UserEvent::ComparePressed, UserEvent::AddConfirmed] {
            assert_eq!(refused(&mut shell, user(press)), Refusal::Unexpected);
        }
    }
    // The library knew it, and does not any more: when the number is computed, and
    // when it is compared.
    for mut shell in to_compare() {
        let op = compare_opened(&mut shell);
        moved(&mut shell, number_came(op, Err(NumberFault::NotAContact)));
        assert_eq!(step(&shell), AddStep::Refused(AddFault::KeysChanged));
    }
    for mut shell in to_compare() {
        let op = compare_opened(&mut shell);
        moved(&mut shell, number_came(op, Ok(())));
        typed(&mut shell, Err(NumberFault::NotAContact));
        assert_eq!(step(&shell), AddStep::Refused(AddFault::KeysChanged));
    }
}

#[test]
fn an_account_that_changed_meanwhile_has_its_number_computed_again() {
    for mut shell in to_compare() {
        let first = compare_opened(&mut shell);
        moved(&mut shell, number_came(first, Ok(())));
        let effect = typed(&mut shell, Err(NumberFault::Retry));
        let ShellEffect::LoadNumber { op, account } = effect else {
            panic!("the old number stays: {effect:?}");
        };
        assert_eq!(account, key(11));
        let check = Check::Refused(NumberFault::Retry);
        assert_eq!(
            step(&shell),
            AddStep::Comparing {
                number: Number::Loading(op),
                check,
            }
        );
        // The number of the first operation comes too late.
        refused(&mut shell, number_came(first, Ok(())));
        moved(&mut shell, number_came(op, Ok(())));
        typed(&mut shell, Ok(Trust::Verified));
        assert_eq!(keys(&shell), Some(AddKeys::Compared));
    }
}

#[test]
fn a_number_that_could_not_be_computed_says_so_and_not_now_goes_back() {
    for mut shell in to_compare() {
        let op = compare_opened(&mut shell);
        moved(&mut shell, number_came(op, Err(NumberFault::Unclassified)));
        assert_eq!(
            step(&shell),
            AddStep::Comparing {
                number: Number::Failed(NumberFault::Unclassified),
                check: Check::Typing,
            }
        );
        moved(&mut shell, user(UserEvent::CompareCancelled));
        assert_eq!(step(&shell), AddStep::Refused(AddFault::KeysToCompare));
        // It is computed at the press only, and once for each.
        assert_ne!(compare_opened(&mut shell), op);
    }
}

#[test]
fn whatever_leaves_the_card_drops_the_account_of_the_refused_add() {
    type Change = fn(&mut Shell);
    let states: [Change; 3] = [
        |_| {},
        |shell| {
            compare_opened(shell);
        },
        matched,
    ];
    for press in [
        UserEvent::BackPressed,
        UserEvent::CloseAddPressed,
        UserEvent::WayPressed(Way::Card),
    ] {
        for state in states {
            for mut shell in to_compare() {
                state(&mut shell);
                let effect = moved(&mut shell, user(press.clone()));
                assert_eq!(effect, ShellEffect::LeaveAdd, "{press:?}");
                assert_eq!(shell.add.as_ref().and_then(AddFlow::keys), None);
            }
        }
        // The control: with no refusal there is nothing to drop.
        for mut shell in asking() {
            let effect = moved(&mut shell, user(press.clone()));
            assert_eq!(effect, ShellEffect::None, "{press:?}");
        }
    }
}

#[test]
fn a_comparison_that_runs_holds_the_card_and_its_late_answer_adds_nobody() {
    for mut shell in to_compare() {
        let op = compare_opened(&mut shell);
        moved(&mut shell, number_came(op, Ok(())));
        let number = TypedNumber::new("12345".to_owned());
        let effect = moved(&mut shell, user(UserEvent::NumberSubmitted(number)));
        let ShellEffect::Verify { op, account, .. } = effect else {
            panic!("nothing is compared: {effect:?}");
        };
        for press in [
            UserEvent::BackPressed,
            UserEvent::AddConfirmed,
            UserEvent::CompareCancelled,
        ] {
            assert_eq!(refused(&mut shell, user(press)), Refusal::Busy);
        }
        // The dialog closes all the same: nothing was added.
        moved(&mut shell, user(UserEvent::CloseAddPressed));
        let answer = Ok(Trust::NotVerified);
        moved(
            &mut shell,
            port(PortAnswer::Verified {
                op,
                account,
                answer,
            }),
        );
        assert_eq!(shell.add, None);
        assert!(!shell.holds(key(11)));
    }
}

#[test]
fn a_number_of_another_account_is_not_shown_on_the_card() {
    // An answer for an account that is not on the card is not taken for it.
    for mut shell in to_compare() {
        let op = compare_opened(&mut shell);
        let other = port(PortAnswer::NumberLoaded {
            op,
            account: key(12),
            answer: Ok(number()),
        });
        assert_eq!(refused(&mut shell, other), Refusal::Unexpected);
    }
}
