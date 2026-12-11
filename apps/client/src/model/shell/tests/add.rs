// SPDX-License-Identifier: AGPL-3.0-only
//! The add flow: one test per row of its table, one per refusal.

use super::{moved, refused, reload, report};
use crate::model::shell::{
    AddFlow, AddPhase, AddStep, Check, OwnCard, PortAnswer, Refusal, Shell, ShellEffect,
    ShellEvent, UserEvent, Way,
};
use crate::port::chat::{
    AddFault, CardFault, CardText, FindFault, PasteFault, PastedCard, SearchText,
};
use crate::port::doubles::chat::{added, card_found, found, key};

fn user(event: UserEvent) -> ShellEvent {
    ShellEvent::User(event)
}

fn answer(answer: PortAnswer) -> ShellEvent {
    ShellEvent::Port(answer)
}

fn typed(text: &str) -> SearchText {
    SearchText::new(text.to_owned())
}

fn open() -> Shell {
    let mut shell = Shell::new();
    moved(&mut shell, answer(PortAnswer::Started(Ok(report()))));
    shell
}

/// The add flow, open on the way `way` at `phase`.
fn at(way: Way, phase: AddPhase) -> Shell {
    let mut shell = open();
    shell.add = Some(AddFlow { way, phase });
    shell.card = OwnCard::Loading;
    shell
}

fn results() -> AddPhase {
    AddPhase::Results {
        typed: typed("ana"),
        found: vec![found(5, "ana"), found(6, "ana")],
    }
}

fn chosen(step: AddStep) -> AddPhase {
    AddPhase::Chosen {
        typed: typed("ana"),
        found: vec![found(5, "ana"), found(6, "ana")],
        chosen: found(6, "ana"),
        step,
    }
}

fn card_read(step: AddStep) -> AddPhase {
    AddPhase::CardRead {
        card: card_found(7),
        step,
    }
}

#[test]
fn add_opens_the_flow_by_username_and_makes_the_own_card() {
    let mut shell = open();
    assert_eq!(
        moved(&mut shell, user(UserEvent::AddPressed)),
        ShellEffect::LoadCard
    );
    assert_eq!(
        shell.add,
        Some(AddFlow {
            way: Way::Username,
            phase: AddPhase::Idle
        })
    );
    assert_eq!(shell.card, OwnCard::Loading);
}

#[test]
fn add_does_not_make_a_card_it_holds_or_makes_already() {
    for card in [
        OwnCard::Loading,
        OwnCard::Shown {
            text: CardText::new("02ab".to_owned()),
            copied: false,
        },
    ] {
        let mut shell = open();
        shell.card = card.clone();
        assert_eq!(
            moved(&mut shell, user(UserEvent::AddPressed)),
            ShellEffect::None
        );
        assert_eq!(shell.card, card);
    }
}

#[test]
fn add_makes_again_a_card_that_could_not_be_made() {
    let mut shell = open();
    shell.card = OwnCard::Failed(CardFault::Unreachable);
    assert_eq!(
        moved(&mut shell, user(UserEvent::AddPressed)),
        ShellEffect::LoadCard
    );
}

#[test]
fn add_while_the_flow_is_open_is_refused() {
    let mut shell = at(Way::Username, AddPhase::Idle);
    assert_eq!(
        refused(&mut shell, user(UserEvent::AddPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_segment_turns_the_way_and_empties_the_form() {
    let mut shell = at(Way::Username, results());
    assert_eq!(
        moved(&mut shell, user(UserEvent::WayPressed(Way::Card))),
        ShellEffect::None
    );
    assert_eq!(
        shell.add,
        Some(AddFlow {
            way: Way::Card,
            phase: AddPhase::Idle
        })
    );
}

#[test]
fn a_segment_while_a_call_runs_is_busy() {
    for phase in [
        AddPhase::Searching(typed("ana")),
        AddPhase::Reading,
        chosen(AddStep::Adding),
        card_read(AddStep::Adding),
    ] {
        let mut shell = at(Way::Username, phase);
        assert_eq!(
            refused(&mut shell, user(UserEvent::WayPressed(Way::Card))),
            Refusal::Busy
        );
    }
}

#[test]
fn a_search_runs_the_trimmed_name() {
    for phase in [
        AddPhase::Idle,
        results(),
        AddPhase::NotFound(typed("x")),
        AddPhase::FindRefused {
            typed: typed("x"),
            fault: FindFault::Unreachable,
        },
    ] {
        let mut shell = at(Way::Username, phase);
        let event = user(UserEvent::SearchSubmitted(typed("  ana \n")));
        assert_eq!(moved(&mut shell, event), ShellEffect::Search(typed("ana")));
        assert_eq!(
            shell.add.map(|flow| flow.phase),
            Some(AddPhase::Searching(typed("ana")))
        );
    }
}

#[test]
fn an_empty_search_is_refused() {
    let mut shell = at(Way::Username, AddPhase::Idle);
    let event = user(UserEvent::SearchSubmitted(typed("   ")));
    assert_eq!(refused(&mut shell, event), Refusal::Empty);
}

#[test]
fn a_search_while_one_runs_is_busy_and_one_on_the_card_way_is_refused() {
    let mut shell = at(Way::Username, AddPhase::Searching(typed("ana")));
    let event = user(UserEvent::SearchSubmitted(typed("bo")));
    assert_eq!(refused(&mut shell, event.clone()), Refusal::Busy);
    let mut shell = at(Way::Card, AddPhase::Idle);
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
}

#[test]
fn a_search_with_no_flow_is_refused() {
    let mut shell = open();
    let event = user(UserEvent::SearchSubmitted(typed("ana")));
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
}

#[test]
fn the_results_of_a_search_are_shown_and_none_is_chosen() {
    let mut shell = at(Way::Username, AddPhase::Searching(typed("ana")));
    let list = vec![found(5, "ana"), found(6, "ana")];
    let event = answer(PortAnswer::Searched(Ok(list.clone())));
    assert_eq!(moved(&mut shell, event), ShellEffect::None);
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(AddPhase::Results {
            typed: typed("ana"),
            found: list
        })
    );
}

#[test]
fn a_search_that_found_nobody_says_so() {
    let mut shell = at(Way::Username, AddPhase::Searching(typed("ana")));
    moved(&mut shell, answer(PortAnswer::Searched(Ok(Vec::new()))));
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(AddPhase::NotFound(typed("ana")))
    );
}

#[test]
fn a_refused_search_keeps_its_fault() {
    for fault in [
        FindFault::Format,
        FindFault::FullHandle,
        FindFault::NotComplete,
        FindFault::Unreachable,
        FindFault::Refused,
        FindFault::Closed,
        FindFault::Unclassified,
    ] {
        let mut shell = at(Way::Username, AddPhase::Searching(typed("ana")));
        moved(&mut shell, answer(PortAnswer::Searched(Err(fault))));
        assert_eq!(
            shell.add.map(|flow| flow.phase),
            Some(AddPhase::FindRefused {
                typed: typed("ana"),
                fault
            })
        );
    }
}

#[test]
fn an_answer_of_a_search_nobody_waits_for_is_refused() {
    let mut shell = at(Way::Username, results());
    let event = answer(PortAnswer::Searched(Ok(Vec::new())));
    assert_eq!(refused(&mut shell, event.clone()), Refusal::Unexpected);
    let mut shell = open();
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
}

#[test]
fn choosing_a_result_asks_for_no_effect() {
    let mut shell = at(Way::Username, results());
    assert_eq!(
        moved(&mut shell, user(UserEvent::ResultPressed(key(6)))),
        ShellEffect::None
    );
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(chosen(AddStep::Preview))
    );
}

#[test]
fn a_result_the_search_did_not_find_is_refused() {
    let mut shell = at(Way::Username, results());
    let event = user(UserEvent::ResultPressed(key(9)));
    assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
}

#[test]
fn back_from_the_preview_keeps_the_results() {
    for step in [AddStep::Preview, AddStep::Refused(AddFault::Unreachable)] {
        let mut shell = at(Way::Username, chosen(step));
        assert_eq!(
            moved(&mut shell, user(UserEvent::BackPressed)),
            ShellEffect::None
        );
        assert_eq!(shell.add.map(|flow| flow.phase), Some(results()));
    }
}

#[test]
fn back_from_a_card_read_empties_the_form() {
    let mut shell = at(Way::Card, card_read(AddStep::Preview));
    moved(&mut shell, user(UserEvent::BackPressed));
    assert_eq!(shell.add.map(|flow| flow.phase), Some(AddPhase::Idle));
}

#[test]
fn back_while_the_add_runs_is_busy() {
    let mut shell = at(Way::Username, chosen(AddStep::Adding));
    assert_eq!(
        refused(&mut shell, user(UserEvent::BackPressed)),
        Refusal::Busy
    );
}

#[test]
fn add_confirmed_asks_for_one_add() {
    let mut shell = at(Way::Username, chosen(AddStep::Preview));
    assert_eq!(
        moved(&mut shell, user(UserEvent::AddConfirmed)),
        ShellEffect::AddFound(key(6))
    );
    assert_eq!(
        shell.add.as_ref().map(|flow| flow.phase.clone()),
        Some(chosen(AddStep::Adding))
    );
    assert_eq!(
        refused(&mut shell, user(UserEvent::AddConfirmed)),
        Refusal::Busy
    );
}

#[test]
fn a_refused_add_can_be_tried_again() {
    let mut shell = at(
        Way::Username,
        chosen(AddStep::Refused(AddFault::Unreachable)),
    );
    assert_eq!(
        moved(&mut shell, user(UserEvent::AddConfirmed)),
        ShellEffect::AddFound(key(6))
    );
}

#[test]
fn add_confirmed_with_nothing_chosen_is_refused() {
    for phase in [AddPhase::Idle, results()] {
        let mut shell = at(Way::Username, phase);
        assert_eq!(
            refused(&mut shell, user(UserEvent::AddConfirmed)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn a_pasted_card_is_read_and_nothing_is_stored() {
    let mut shell = at(Way::Card, AddPhase::Idle);
    let event = user(UserEvent::CardSubmitted(PastedCard::new(
        "\n 02ab \n".to_owned(),
    )));
    assert_eq!(
        moved(&mut shell, event),
        ShellEffect::ReadCard(PastedCard::new("02ab".to_owned()))
    );
    assert_eq!(shell.add.map(|flow| flow.phase), Some(AddPhase::Reading));
}

#[test]
fn an_empty_paste_is_refused_and_one_on_the_username_way_too() {
    let mut shell = at(Way::Card, AddPhase::Idle);
    let empty = user(UserEvent::CardSubmitted(PastedCard::new(" ".to_owned())));
    assert_eq!(refused(&mut shell, empty), Refusal::Empty);
    let mut shell = at(Way::Username, AddPhase::Idle);
    let card = user(UserEvent::CardSubmitted(PastedCard::new("02".to_owned())));
    assert_eq!(refused(&mut shell, card), Refusal::Unexpected);
}

#[test]
fn a_card_read_shows_who_it_is_for() {
    let mut shell = at(Way::Card, AddPhase::Reading);
    let event = answer(PortAnswer::CardRead(Ok(card_found(7))));
    assert_eq!(moved(&mut shell, event), ShellEffect::None);
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(card_read(AddStep::Preview))
    );
}

#[test]
fn a_text_that_is_no_card_keeps_its_fault() {
    for fault in [
        PasteFault::NotACard,
        PasteFault::TooLarge,
        PasteFault::Truncated,
        PasteFault::UnknownVersion,
        PasteFault::InvalidCount,
        PasteFault::Unusable,
        PasteFault::TrailingBytes,
        PasteFault::Closed,
    ] {
        let mut shell = at(Way::Card, AddPhase::Reading);
        moved(&mut shell, answer(PortAnswer::CardRead(Err(fault))));
        assert_eq!(
            shell.add.map(|flow| flow.phase),
            Some(AddPhase::PasteRefused(fault))
        );
    }
}

#[test]
fn adding_the_account_of_a_card_asks_for_one_add_card() {
    let mut shell = at(Way::Card, card_read(AddStep::Preview));
    assert_eq!(
        moved(&mut shell, user(UserEvent::AddConfirmed)),
        ShellEffect::AddCard(key(7))
    );
}

#[test]
fn an_add_shows_the_number_and_reads_the_list_again() {
    for phase in [chosen(AddStep::Adding), card_read(AddStep::Adding)] {
        let mut shell = at(Way::Username, phase);
        let event = answer(PortAnswer::Added(Ok(added(6, "Ana"))));
        let effect = moved(&mut shell, event);
        assert_eq!(effect, reload(&shell));
        assert!(shell.contacts.loading);
        assert_eq!(
            shell.add.map(|flow| flow.phase),
            Some(AddPhase::Added {
                added: added(6, "Ana"),
                check: Check::Idle
            })
        );
    }
}

#[test]
fn a_refused_add_keeps_the_preview_with_its_fault() {
    let mut shell = at(Way::Username, chosen(AddStep::Adding));
    let event = answer(PortAnswer::Added(Err(AddFault::OwnAccount)));
    assert_eq!(moved(&mut shell, event), ShellEffect::None);
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(chosen(AddStep::Refused(AddFault::OwnAccount)))
    );
}

#[test]
fn back_from_the_added_contact_closes_the_flow_and_the_contact_stays() {
    let mut shell = at(
        Way::Username,
        AddPhase::Added {
            added: added(6, "Ana"),
            check: Check::Idle,
        },
    );
    assert_eq!(
        moved(&mut shell, user(UserEvent::BackPressed)),
        ShellEffect::None
    );
    assert_eq!(shell.add, None);
}

#[test]
fn close_ends_the_flow_from_any_phase() {
    for phase in [
        AddPhase::Idle,
        results(),
        chosen(AddStep::Adding),
        AddPhase::Reading,
    ] {
        let mut shell = at(Way::Username, phase);
        assert_eq!(
            moved(&mut shell, user(UserEvent::CloseAddPressed)),
            ShellEffect::None
        );
        assert_eq!(shell.add, None);
    }
}

#[test]
fn a_late_add_answer_after_close_reads_the_list_again() {
    let mut shell = at(Way::Username, chosen(AddStep::Adding));
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    let event = answer(PortAnswer::Added(Ok(added(6, "Ana"))));
    let effect = moved(&mut shell, event);
    assert_eq!(effect, reload(&shell));
    assert_eq!(shell.add, None);
    let late_fault = answer(PortAnswer::Added(Err(AddFault::Unreachable)));
    assert_eq!(refused(&mut shell, late_fault), Refusal::Unexpected);
}

#[test]
fn close_with_no_flow_is_refused() {
    let mut shell = open();
    assert_eq!(
        refused(&mut shell, user(UserEvent::CloseAddPressed)),
        Refusal::Unexpected
    );
}
