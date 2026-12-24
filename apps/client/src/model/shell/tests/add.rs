// SPDX-License-Identifier: AGPL-3.0-only
//! The add flow: one test per row of its table, one per refusal.

use super::{moved, op, refused, reload, report, user};
use crate::model::shell::{
    AddFlow, AddPhase, AddStep, Check, Main, OwnCard, PortAnswer, Qr, Refusal, Shell, ShellEffect,
    ShellEvent, UserEvent, Way,
};
use crate::port::chat::{
    AddAnswer, AddFault, Added, AddedBy, CardFault, CardText, ChatEvent, ContactLine, ContactName,
    ContactPage, FindFault, HasWritten, MessageText, NodesChange, PasteFault, PastedCard,
    SearchText, Trust,
};
use crate::port::doubles::chat::{
    account_number, added, card_found, contact, found, key, known_as,
};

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
    shell.add = Some(AddFlow {
        way,
        phase,
        compared: false,
    });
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
    card_read_of(7, step)
}

/// The card of the account `n`, read, at `step`.
fn card_read_of(n: u8, step: AddStep) -> AddPhase {
    AddPhase::CardRead {
        card: card_found(n),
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
            phase: AddPhase::Idle,
            compared: false,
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
            qr: Qr::of("02ab"),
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
            phase: AddPhase::Idle,
            compared: false,
        })
    );
}

#[test]
fn a_segment_while_a_call_runs_is_busy() {
    for phase in [
        AddPhase::Searching(typed("ana"), op(0)),
        AddPhase::Reading(op(0)),
        chosen(AddStep::Adding(op(0))),
        card_read(AddStep::Adding(op(0))),
    ] {
        let mut shell = at(Way::Username, phase);
        assert_eq!(
            refused(&mut shell, user(UserEvent::WayPressed(Way::Card))),
            Refusal::Busy
        );
    }
}

#[test]
fn a_search_runs_the_text_as_it_was_typed() {
    // The spaces go on too: the library reads a full username, and only the
    // backend knows which text is one.
    for phase in [
        AddPhase::Idle,
        results(),
        AddPhase::NotFound(typed("x")),
        AddPhase::FindRefused {
            typed: typed("x"),
            fault: FindFault::Unreachable,
        },
    ] {
        for text in ["  ana \n", " Ana#k7q2-m9xd-3f6t-hw48\t", "a#b#c"] {
            let mut shell = at(Way::Username, phase.clone());
            let event = user(UserEvent::SearchSubmitted(typed(text)));
            assert_eq!(
                moved(&mut shell, event),
                ShellEffect::Search {
                    op: op(1),
                    typed: typed(text)
                }
            );
            assert_eq!(
                shell.add.map(|flow| flow.phase),
                Some(AddPhase::Searching(typed(text), op(1)))
            );
        }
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
    let mut shell = at(Way::Username, AddPhase::Searching(typed("ana"), op(0)));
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
    let mut shell = at(Way::Username, AddPhase::Searching(typed("ana"), op(0)));
    let list = vec![found(5, "ana"), found(6, "ana")];
    let event = answer(PortAnswer::Searched {
        op: op(0),
        answer: Ok(list.clone()),
    });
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
    let mut shell = at(Way::Username, AddPhase::Searching(typed("ana"), op(0)));
    moved(
        &mut shell,
        answer(PortAnswer::Searched {
            op: op(0),
            answer: Ok(Vec::new()),
        }),
    );
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(AddPhase::NotFound(typed("ana")))
    );
}

#[test]
fn a_refused_search_keeps_its_fault() {
    for fault in [
        FindFault::Format,
        FindFault::Suffix,
        FindFault::NotComplete,
        FindFault::Unreachable,
        FindFault::Refused,
        FindFault::Closed,
        FindFault::Unclassified,
    ] {
        let mut shell = at(Way::Username, AddPhase::Searching(typed("ana"), op(0)));
        moved(
            &mut shell,
            answer(PortAnswer::Searched {
                op: op(0),
                answer: Err(fault),
            }),
        );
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
    let event = answer(PortAnswer::Searched {
        op: op(0),
        answer: Ok(Vec::new()),
    });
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
    let mut shell = at(Way::Username, chosen(AddStep::Adding(op(0))));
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
        ShellEffect::AddFound {
            op: op(1),
            account: key(6)
        }
    );
    assert_eq!(
        shell.add.as_ref().map(|flow| flow.phase.clone()),
        Some(chosen(AddStep::Adding(op(1))))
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
        ShellEffect::AddFound {
            op: op(1),
            account: key(6)
        }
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
fn a_pasted_card_is_read_as_pasted_and_nothing_is_stored() {
    // The text reaches the port with its blanks: the library reads the card text, and its size
    // limit and its one canonical spelling see what was pasted.
    let mut shell = at(Way::Card, AddPhase::Idle);
    let event = user(UserEvent::CardSubmitted(PastedCard::new(
        "\n 02ab \n".to_owned(),
    )));
    assert_eq!(
        moved(&mut shell, event),
        ShellEffect::ReadCard {
            op: op(1),
            pasted: PastedCard::new("\n 02ab \n".to_owned())
        }
    );
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(AddPhase::Reading(op(1)))
    );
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
    let mut shell = at(Way::Card, AddPhase::Reading(op(0)));
    let event = answer(PortAnswer::CardRead {
        op: op(0),
        answer: Ok(card_found(7)),
    });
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
        let mut shell = at(Way::Card, AddPhase::Reading(op(0)));
        moved(
            &mut shell,
            answer(PortAnswer::CardRead {
                op: op(0),
                answer: Err(fault),
            }),
        );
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
        ShellEffect::AddCard {
            op: op(1),
            account: key(7)
        }
    );
}

#[test]
fn an_add_shows_the_number_and_reads_the_list_again() {
    for phase in [
        chosen(AddStep::Adding(op(0))),
        card_read(AddStep::Adding(op(0))),
    ] {
        let mut shell = at(Way::Username, phase);
        let event = answer(PortAnswer::Added {
            op: op(0),
            answer: Ok(added(6, "Ana").into()),
        });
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
    let mut shell = at(Way::Username, chosen(AddStep::Adding(op(0))));
    let event = answer(PortAnswer::Added {
        op: op(0),
        answer: Err(AddFault::OwnAccount),
    });
    assert_eq!(moved(&mut shell, event), ShellEffect::None);
    assert_eq!(
        shell.add.map(|flow| flow.phase),
        Some(chosen(AddStep::Refused(AddFault::OwnAccount)))
    );
}

/// The add of the account 6 from a search and from a card, each waiting for its
/// answer as the operation 0.
fn both_ways() -> [Shell; 2] {
    [
        at(Way::Username, chosen(AddStep::Adding(op(0)))),
        at(Way::Card, card_read_of(6, AddStep::Adding(op(0)))),
    ]
}

/// The answer of the add that runs as the operation 0.
fn ended(answer: Result<AddAnswer, AddFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Added { op: op(0), answer })
}

#[test]
fn a_store_error_after_the_account_was_kept_opens_the_chat() {
    let kept = known_as(6, "Ana", AddedBy::Card, HasWritten::NoneStored);
    for mut shell in both_ways() {
        let effect = moved(&mut shell, ended(Ok(AddAnswer::Kept(kept.clone()))));
        assert_eq!(
            effect,
            ShellEffect::LoadPage {
                with: key(6),
                older: None
            }
        );
        assert_eq!(shell.add, None);
        assert!(matches!(&shell.main, Main::Conversation(chat) if chat.with == key(6)));
        assert_eq!(shell.row(key(6)), Some(&kept));
    }
}

#[test]
fn a_contact_kept_all_the_same_has_one_row_and_a_list_read_before_it_is_read_again() {
    let kept = known_as(6, "Ana", AddedBy::Username, HasWritten::NoneStored);
    let [mut shell, _] = both_ways();
    shell.contacts.rows = vec![contact(6, "Old"), contact(7, "Bo")];
    shell.contacts.loading = true;
    moved(&mut shell, ended(Ok(AddAnswer::Kept(kept.clone()))));
    assert_eq!(shell.contacts.rows, [kept, contact(7, "Bo")]);
    let page = ContactPage {
        rows: vec![contact(7, "Bo")],
        ..ContactPage::default()
    };
    let effect = moved(&mut shell, answer(PortAnswer::ContactsLoaded(Ok(page))));
    assert!(matches!(effect, ShellEffect::LoadContacts { .. }));
    assert!(matches!(&shell.main, Main::Conversation(chat) if chat.with == key(6)));
}

#[test]
fn a_store_error_with_the_contact_not_in_the_list_keeps_the_text_of_the_fault() {
    for fault in [AddFault::Store, AddFault::Unclassified] {
        for mut shell in both_ways() {
            assert_eq!(moved(&mut shell, ended(Err(fault))), ShellEffect::None);
            assert_eq!(step_of(&shell), AddStep::Refused(fault));
        }
    }
}

#[test]
fn a_store_error_with_a_list_that_cannot_be_read_does_not_say_that_nothing_was_added() {
    use crate::model::shell::strings::add::add_fault;
    use crate::model::shell::tests::texts::notice_said;
    for mut shell in both_ways() {
        moved(&mut shell, ended(Err(AddFault::NotKnown)));
        assert_eq!(step_of(&shell), AddStep::Refused(AddFault::NotKnown));
    }
    let (title, text) = notice_said(add_fault(AddFault::NotKnown));
    assert_eq!(title, "It is not known whether the contact was added.");
    assert_eq!(
        text,
        "Pigeon Swarm could not read your contacts to check. Lock Pigeon Swarm and unlock it, then look for this person in your chats. Add them again only if they are not there."
    );
}

/// The step of the add that `shell` shows.
#[track_caller]
fn step_of(shell: &Shell) -> AddStep {
    match shell.add.as_ref().map(|flow| &flow.phase) {
        Some(AddPhase::Chosen { step, .. } | AddPhase::CardRead { step, .. }) => step.clone(),
        other => panic!("no add is asked: {other:?}"),
    }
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
fn close_ends_the_flow_from_any_phase_but_a_running_add() {
    for phase in [
        AddPhase::Idle,
        AddPhase::Searching(typed("ana"), op(0)),
        results(),
        chosen(AddStep::Preview),
        chosen(AddStep::Refused(AddFault::Unreachable)),
        AddPhase::Reading(op(0)),
        card_read(AddStep::Preview),
        card_read(AddStep::Refused(AddFault::Unreachable)),
        AddPhase::Added {
            added: added(6, "Ana"),
            check: Check::Checking(op(0)),
        },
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
fn a_running_add_cannot_be_closed() {
    // Its answer says what the add deleted, and only this flow shows it.
    for phase in [
        chosen(AddStep::Adding(op(0))),
        card_read(AddStep::Adding(op(0))),
    ] {
        let mut shell = at(Way::Username, phase.clone());
        assert_eq!(
            refused(&mut shell, user(UserEvent::CloseAddPressed)),
            Refusal::Busy
        );
        assert_phase(&shell, &phase);
    }
}

#[test]
fn a_lock_ends_the_flow_while_an_add_runs() {
    for phase in [
        chosen(AddStep::Adding(op(0))),
        card_read(AddStep::Adding(op(0))),
    ] {
        let mut shell = at(Way::Username, phase);
        assert_eq!(
            moved(&mut shell, user(UserEvent::LockPressed)),
            ShellEffect::Lock
        );
        moved(&mut shell, answer(PortAnswer::Locked));
        assert_eq!(shell, Shell::new());
    }
}

#[test]
fn close_with_no_flow_is_refused() {
    let mut shell = open();
    assert_eq!(
        refused(&mut shell, user(UserEvent::CloseAddPressed)),
        Refusal::Unexpected
    );
}

/// The flow of `shell` is at `phase`.
#[track_caller]
fn assert_phase(shell: &Shell, phase: &AddPhase) {
    assert_eq!(shell.add.as_ref().map(|flow| &flow.phase), Some(phase));
}

/// Opens the flow, which makes the own card the first time.
fn flow_open(shell: &mut Shell) {
    moved(shell, user(UserEvent::AddPressed));
}

#[test]
fn the_answer_of_a_search_that_was_closed_never_lands_in_the_next_search() {
    let mut shell = open();
    flow_open(&mut shell);
    assert_eq!(
        moved(&mut shell, user(UserEvent::SearchSubmitted(typed("ana")))),
        ShellEffect::Search {
            op: op(1),
            typed: typed("ana")
        }
    );
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    flow_open(&mut shell);
    assert_eq!(
        moved(
            &mut shell,
            user(UserEvent::SearchSubmitted(typed("beatriz")))
        ),
        ShellEffect::Search {
            op: op(2),
            typed: typed("beatriz")
        }
    );
    let ana = answer(PortAnswer::Searched {
        op: op(1),
        answer: Ok(vec![found(5, "ana")]),
    });
    assert_eq!(refused(&mut shell, ana), Refusal::Unexpected);
    assert_phase(&shell, &AddPhase::Searching(typed("beatriz"), op(2)));
    let beatriz = answer(PortAnswer::Searched {
        op: op(2),
        answer: Ok(vec![found(6, "beatriz")]),
    });
    assert_eq!(moved(&mut shell, beatriz), ShellEffect::None);
    assert_phase(
        &shell,
        &AddPhase::Results {
            typed: typed("beatriz"),
            found: vec![found(6, "beatriz")],
        },
    );
}

#[test]
fn the_answer_of_a_search_that_failed_late_never_refuses_the_next_search() {
    let mut shell = open();
    flow_open(&mut shell);
    moved(&mut shell, user(UserEvent::SearchSubmitted(typed("ana"))));
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    flow_open(&mut shell);
    moved(&mut shell, user(UserEvent::SearchSubmitted(typed("bo"))));
    let late = answer(PortAnswer::Searched {
        op: op(1),
        answer: Err(FindFault::Unreachable),
    });
    assert_eq!(refused(&mut shell, late), Refusal::Unexpected);
    assert_phase(&shell, &AddPhase::Searching(typed("bo"), op(2)));
}

#[test]
fn the_answer_of_a_card_that_was_closed_never_lands_in_the_next_card() {
    let mut shell = open();
    flow_open(&mut shell);
    moved(&mut shell, user(UserEvent::WayPressed(Way::Card)));
    let paste = |text: &str| user(UserEvent::CardSubmitted(PastedCard::new(text.to_owned())));
    assert_eq!(
        moved(&mut shell, paste("02ab")),
        ShellEffect::ReadCard {
            op: op(1),
            pasted: PastedCard::new("02ab".to_owned())
        }
    );
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    flow_open(&mut shell);
    moved(&mut shell, user(UserEvent::WayPressed(Way::Card)));
    assert_eq!(
        moved(&mut shell, paste("02cd")),
        ShellEffect::ReadCard {
            op: op(2),
            pasted: PastedCard::new("02cd".to_owned())
        }
    );
    let first = answer(PortAnswer::CardRead {
        op: op(1),
        answer: Ok(card_found(7)),
    });
    assert_eq!(refused(&mut shell, first), Refusal::Unexpected);
    assert_phase(&shell, &AddPhase::Reading(op(2)));
    let second = answer(PortAnswer::CardRead {
        op: op(2),
        answer: Ok(card_found(8)),
    });
    moved(&mut shell, second);
    assert_phase(&shell, &card_read_of(8, AddStep::Preview));
}

#[test]
fn the_answer_of_another_add_never_lands_in_the_add_that_waits() {
    let waiting = card_read_of(7, AddStep::Adding(op(4)));
    let mut shell = at(Way::Card, waiting.clone());
    // Another add ended: it is stored, so the list is read again, and the add
    // that waits is not touched.
    let first = answer(PortAnswer::Added {
        op: op(2),
        answer: Ok(added(6, "Ana").into()),
    });
    let effect = moved(&mut shell, first);
    assert_eq!(effect, reload(&shell));
    assert_phase(&shell, &waiting);
    // The same for one that the library kept before it failed.
    let mut other = at(Way::Card, waiting.clone());
    let kept = Ok(AddAnswer::Kept(contact(6, "Ana")));
    let effect = moved(
        &mut other,
        answer(PortAnswer::Added {
            op: op(2),
            answer: kept,
        }),
    );
    assert_eq!(effect, reload(&other));
    assert_phase(&other, &waiting);
    // A refusal of another add changes nothing.
    let other_fault = answer(PortAnswer::Added {
        op: op(2),
        answer: Err(AddFault::Unreachable),
    });
    assert_eq!(refused(&mut shell, other_fault), Refusal::Unexpected);
    assert_phase(&shell, &waiting);
    // The add that waits takes its own answer.
    let second = answer(PortAnswer::Added {
        op: op(4),
        answer: Ok(added(7, "Bo").into()),
    });
    moved(&mut shell, second);
    assert_phase(
        &shell,
        &AddPhase::Added {
            added: added(7, "Bo"),
            check: Check::Idle,
        },
    );
}

/// The flow through a search to the add of the account 6, which runs as the
/// operation 2.
fn adding_ana() -> Shell {
    let mut shell = open();
    flow_open(&mut shell);
    moved(&mut shell, user(UserEvent::SearchSubmitted(typed("ana"))));
    moved(
        &mut shell,
        answer(PortAnswer::Searched {
            op: op(1),
            answer: Ok(vec![found(6, "ana")]),
        }),
    );
    moved(&mut shell, user(UserEvent::ResultPressed(key(6))));
    assert_eq!(
        moved(&mut shell, user(UserEvent::AddConfirmed)),
        ShellEffect::AddFound {
            op: op(2),
            account: key(6)
        }
    );
    shell
}

#[test]
fn a_close_while_the_add_runs_loses_neither_the_contact_nor_the_deleted_messages() {
    let mut shell = adding_ana();
    assert_eq!(
        refused(&mut shell, user(UserEvent::CloseAddPressed)),
        Refusal::Busy
    );
    let told = Added {
        removed: 2,
        ..added(6, "Ana")
    };
    let ended = answer(PortAnswer::Added {
        op: op(2),
        answer: Ok(told.clone().into()),
    });
    let effect = moved(&mut shell, ended);
    assert_eq!(effect, reload(&shell));
    assert_phase(
        &shell,
        &AddPhase::Added {
            added: told,
            check: Check::Idle,
        },
    );
    let page = ContactPage {
        rows: vec![contact(1, "Ada"), contact(6, "Ana")],
        unreadable: 0,
        more: None,
    };
    moved(
        &mut shell,
        answer(PortAnswer::ContactsLoaded(Ok(page.clone()))),
    );
    assert!(shell.holds(key(6)));
    assert_eq!(shell.contacts.rows, page.rows);
    let late_fault = answer(PortAnswer::Added {
        op: op(2),
        answer: Err(AddFault::Unreachable),
    });
    assert_eq!(refused(&mut shell, late_fault), Refusal::Unexpected);
    // Once the add ended, the flow closes.
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    assert_eq!(shell.add, None);
}

#[test]
fn an_add_that_ends_while_the_list_is_read_queues_one_more_read() {
    let mut shell = adding_ana();
    // A read of the list runs, and it may have started before the add.
    shell.contacts.loading = true;
    let ended = answer(PortAnswer::Added {
        op: op(2),
        answer: Ok(added(6, "Ana").into()),
    });
    assert_eq!(moved(&mut shell, ended), ShellEffect::None);
    assert!(shell.contacts.again, "one more read is queued");
    // The read that ran does not show the contact; the queued read does.
    let old = ContactPage {
        rows: vec![contact(1, "Ada")],
        unreadable: 0,
        more: None,
    };
    let effect = moved(&mut shell, answer(PortAnswer::ContactsLoaded(Ok(old))));
    assert_eq!(effect, ShellEffect::LoadContacts { keep: 1 });
    let page = ContactPage {
        rows: vec![contact(1, "Ada"), contact(6, "Ana")],
        unreadable: 0,
        more: None,
    };
    moved(&mut shell, answer(PortAnswer::ContactsLoaded(Ok(page))));
    assert!(shell.holds(key(6)));
}

#[test]
fn a_card_that_changed_the_nodes_of_a_contact_is_kept_with_the_answer_of_the_add() {
    for nodes_changed in [NodesChange::None, NodesChange::Card, NodesChange::OwnNode] {
        let mut shell = at(Way::Card, card_read_of(6, AddStep::Adding(op(0))));
        let told = Added {
            nodes_changed,
            ..added(6, "Ana")
        };
        let ended = answer(PortAnswer::Added {
            op: op(0),
            answer: Ok(told.clone().into()),
        });
        moved(&mut shell, ended);
        assert_phase(
            &shell,
            &AddPhase::Added {
                added: told,
                check: Check::Idle,
            },
        );
    }
}

/// The contact 6 as the answer of its add names it: by its account alone, for
/// its profile was not asked for yet.
fn unnamed_ana() -> Added {
    let mut told = added(6, "Ana");
    told.contact.name = ContactName::unnamed(&account_number(6));
    told
}

/// The shell after the add of the contact 6 answered and the list was read.
fn added_ana() -> Shell {
    let mut shell = at(Way::Card, card_read_of(6, AddStep::Adding(op(0))));
    let ended = answer(PortAnswer::Added {
        op: op(0),
        answer: Ok(unnamed_ana().into()),
    });
    moved(&mut shell, ended);
    lists(&mut shell, vec![unnamed_ana().contact]);
    shell
}

/// The list read of `shell` ends with `rows`.
fn lists(shell: &mut Shell, rows: Vec<ContactLine>) {
    assert!(shell.contacts.loading);
    let page = ContactPage {
        rows,
        ..ContactPage::default()
    };
    moved(shell, answer(PortAnswer::ContactsLoaded(Ok(page))));
}

/// The runtime ended what follows an add, or let go of a card, and `shell`
/// reads the list, which has `rows` now.
fn told(shell: &mut Shell, rows: Vec<ContactLine>) {
    let effect = moved(shell, ShellEvent::Runtime(ChatEvent::ContactsChanged));
    assert_eq!(effect, reload(shell));
    lists(shell, rows);
}

#[test]
fn a_confirm_that_finds_another_account_after_the_dialog_closed_reaches_the_contact() {
    let mut shell = added_ana();
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    assert_eq!(shell.facts(key(6)), contact(6, "Ana").facts);
    // What the library keeps of it is what the list says now.
    let row = known_as(6, "Ana", AddedBy::Request, HasWritten::NotKnown);
    told(&mut shell, vec![row.clone()]);
    assert_eq!(shell.facts(key(6)), row.facts);
}

#[test]
fn a_confirm_that_fails_after_the_dialog_closed_keeps_the_contact_and_its_messages_come() {
    let mut shell = added_ana();
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    told(&mut shell, vec![contact(6, "Ana")]);
    assert_eq!(shell.row(key(6)), Some(&contact(6, "Ana")));
    // Until a later try confirms it, a message of it comes with no name, as
    // after the start of the app.
    let text = MessageText::new("hello".to_owned());
    let unnamed = ChatEvent::Unnamed { text: text.clone() };
    moved(&mut shell, ShellEvent::Runtime(unnamed));
    assert_eq!(shell.unnamed.last().map(|line| &line.text), Some(&text));
}

#[test]
fn the_contact_just_added_takes_its_name_from_the_list_and_nothing_else() {
    let mut shell = added_ana();
    let of_a_stranger = contact(8, "Eve");
    told(&mut shell, vec![of_a_stranger]);
    let phase = |added: Added| AddPhase::Added {
        added,
        check: Check::Idle,
    };
    assert_phase(&shell, &phase(unnamed_ana()));
    let row = ContactLine {
        chosen: Some(contact(6, "Ana").name),
        trust: Trust::Verified,
        ..contact(6, "Mum")
    };
    told(&mut shell, vec![row.clone()]);
    let mut named = unnamed_ana();
    named.contact.name = row.name;
    named.contact.chosen = row.chosen;
    assert_phase(&shell, &phase(named));
}
