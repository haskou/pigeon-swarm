// SPDX-License-Identifier: AGPL-3.0-only
//! The note on the name of an open question, and the one press it holds when a
//! contact with a name like it comes while the question is open.

use super::alike::{known, not_whole};
use super::conversation::{chatting, listed};
use super::requests::{marta, on_marta};
use super::{moved, port, refused, user};
use crate::model::shell::name_note::Asks;
use crate::model::shell::{
    AddFlow, AddPhase, NoteSays, Op, PortAnswer, Refusal, Shell, ShellEffect, ShellEvent,
    UserEvent, Way,
};
use crate::port::chat::{
    AcceptFault, AddFault, ChatEvent, ContactLine, ContactName, DeleteFault, Direction,
    HistorySlice, KnownNames, NamedAccount, RequestDeleteFault, RequestTrust, SearchText,
};
use crate::port::doubles::chat::{account_number, contact, found, key, line, named, slice};
use crate::port::space::ClearFault;

/// Every question about one account.
const EVERY: [Asks; 5] = [
    Asks::Add,
    Asks::Accept,
    Asks::DeleteRequest,
    Asks::DeleteContact,
    Asks::DeleteHistory,
];

/// The account and the name that `asks` is about here.
fn about(asks: Asks) -> (u8, &'static str) {
    match asks {
        Asks::Add => (6, "ana"),
        Asks::Accept | Asks::DeleteRequest => (11, "Marta"),
        Asks::DeleteContact | Asks::DeleteHistory => (1, "Ada"),
    }
}

/// Every name there is: the two contacts of the list, those of `others`, the
/// request of Marta and what a search for "ana" found.
fn every(version: u64, others: &[(u8, &str)]) -> KnownNames {
    let mut rows: Vec<ContactLine> = listed().contacts.rows;
    rows.retain(|row| others.iter().all(|(byte, _)| row.account != key(*byte)));
    rows.extend(others.iter().map(|(byte, name)| contact(*byte, name)));
    KnownNames {
        requests: vec![one(11, "Marta")],
        found: vec![one(5, "ana"), one(6, "ana")],
        ..known(version, &rows)
    }
}

/// The account `byte` with the name `name`.
fn one(byte: u8, name: &str) -> NamedAccount {
    let name = ContactName::chosen(name.to_owned());
    named(key(byte), &account_number(byte), &name)
}

/// The names become `known`.
#[track_caller]
fn now_known(shell: &mut Shell, known: KnownNames) {
    let news = ChatEvent::NamesChanged(known.into());
    moved(shell, ShellEvent::Runtime(news));
}

/// The names of `shell` change: beside the ones there always are, the contacts
/// `others`.
#[track_caller]
fn names(shell: &mut Shell, version: u64, others: &[(u8, &str)]) {
    now_known(shell, every(version, others));
}

/// The page of a chat with one message.
fn page() -> HistorySlice {
    slice(vec![line(0, Direction::Received, "hi", 0)])
}

/// The place before the question `asks`, with the contacts `others`, and the
/// press that opens it.
fn before(asks: Asks, others: &[(u8, &str)]) -> (Shell, UserEvent) {
    let (mut shell, opens) = match asks {
        Asks::Add => {
            let mut shell = listed();
            shell.add = Some(AddFlow {
                way: Way::Username,
                phase: AddPhase::Results {
                    typed: SearchText::new("ana".to_owned()),
                    found: vec![found(5, "ana"), found(6, "ana")],
                },
                compared: false,
            });
            (shell, UserEvent::ResultPressed(key(6)))
        }
        Asks::Accept => (
            on_marta(RequestTrust::NotCompared),
            UserEvent::RequestAcceptPressed,
        ),
        Asks::DeleteRequest => (
            on_marta(RequestTrust::NotCompared),
            UserEvent::RequestDeletePressed,
        ),
        Asks::DeleteContact => {
            let mut shell = listed();
            moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
            (shell, UserEvent::DeletePressed)
        }
        Asks::DeleteHistory => (chatting(listed(), 1, page()), UserEvent::EraseThisPressed),
    };
    names(&mut shell, 1, others);
    (shell, opens)
}

/// The question `asks`, open while the contacts `others` are there.
fn open(asks: Asks, others: &[(u8, &str)]) -> Shell {
    let (mut shell, opens) = before(asks, others);
    moved(&mut shell, user(opens));
    shell
}

/// The press that the question `asks` is about.
const fn action(asks: Asks) -> UserEvent {
    match asks {
        Asks::Add => UserEvent::AddConfirmed,
        Asks::Accept | Asks::DeleteRequest => UserEvent::RequestConfirmed,
        Asks::DeleteContact => UserEvent::DeleteConfirmed,
        Asks::DeleteHistory => UserEvent::EraseConfirmed,
    }
}

/// The way out of the question `asks`.
const fn cancel(asks: Asks) -> UserEvent {
    match asks {
        Asks::Add => UserEvent::BackPressed,
        Asks::Accept | Asks::DeleteRequest => UserEvent::RequestCancelled,
        Asks::DeleteContact => UserEvent::DeleteCancelled,
        Asks::DeleteHistory => UserEvent::EraseCancelled,
    }
}

/// Presses the action of `asks`, which calls the port. The operation that runs.
#[track_caller]
fn acts(shell: &mut Shell, asks: Asks) -> Op {
    match (asks, moved(shell, user(action(asks)))) {
        (Asks::Add, ShellEffect::AddFound { op, account }) if account == key(6) => op,
        (Asks::Accept, ShellEffect::AcceptRequest { op, request })
        | (Asks::DeleteRequest, ShellEffect::DeleteRequest { op, request })
            if request == marta().key() =>
        {
            op
        }
        (Asks::DeleteContact, ShellEffect::DeleteContact { op, with })
        | (Asks::DeleteHistory, ShellEffect::DeleteHistory { op, with })
            if with == key(1) =>
        {
            op
        }
        (_, effect) => panic!("{asks:?} came to {effect:?}"),
    }
}

/// Presses the action of `asks`, which is held. The operation of the wait.
#[track_caller]
fn held(shell: &mut Shell, asks: Asks) -> Op {
    let effect = moved(shell, user(action(asks)));
    assert_eq!(effect, ShellEffect::None, "{asks:?}");
    assert_eq!(shell.name_note_says(), NoteSays::Late, "{asks:?}");
    shell.held_wait().expect("the wait of the held press")
}

/// The wait `op` of a held press is over.
fn over(op: Op) -> ShellEvent {
    port(PortAnswer::HeldOver { op })
}

/// The call `op` of `asks` failed.
fn failed(asks: Asks, op: Op) -> ShellEvent {
    port(match asks {
        Asks::Add => PortAnswer::Added {
            op,
            answer: Err(AddFault::Unreachable),
        },
        Asks::Accept => PortAnswer::RequestAccepted {
            op,
            with: key(11),
            answer: Err(AcceptFault::Unreachable),
        },
        Asks::DeleteRequest => PortAnswer::RequestDeleted {
            op,
            with: key(11),
            answer: Err(RequestDeleteFault::Store),
        },
        Asks::DeleteContact => PortAnswer::ContactDeleted {
            op,
            with: key(1),
            answer: Err(DeleteFault::Store),
        },
        Asks::DeleteHistory => PortAnswer::HistoryDeleted {
            op,
            with: key(1),
            answer: Err(ClearFault::Store),
        },
    })
}

#[test]
fn a_question_with_no_other_name_like_it_says_the_plain_note_and_acts() {
    for asks in EVERY {
        let mut shell = open(asks, &[]);
        assert_eq!(shell.name_note_says(), NoteSays::Plain, "{asks:?}");
        acts(&mut shell, asks);
        assert_eq!(shell.held_wait(), None, "{asks:?}");
    }
}

#[test]
fn a_question_that_opens_beside_a_name_like_it_says_so_and_acts() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[(40, name)]);
        assert_eq!(shell.name_note_says(), NoteSays::Shared, "{asks:?}");
        acts(&mut shell, asks);
        assert_eq!(shell.name_note_says(), NoteSays::Shared, "{asks:?}");
    }
}

#[test]
fn a_name_that_comes_while_the_question_is_open_holds_one_press_and_the_double_press() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[]);
        names(&mut shell, 2, &[(40, name)]);
        assert_eq!(shell.name_note_says(), NoteSays::Shared, "{asks:?}");
        assert_eq!(shell.held_wait(), None, "{asks:?}");

        let op = held(&mut shell, asks);
        for _ in 0..3 {
            let refusal = refused(&mut shell, user(action(asks)));
            assert_eq!(refusal, Refusal::Unexpected, "{asks:?}");
        }
        assert_eq!(moved(&mut shell, over(op)), ShellEffect::None);
        assert_eq!(shell.held_wait(), None, "{asks:?}");
        assert_eq!(shell.name_note_says(), NoteSays::Late, "{asks:?}");
        acts(&mut shell, asks);
    }
}

#[test]
fn a_name_that_comes_while_another_contact_cannot_be_read_holds_one_press() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[]);
        now_known(&mut shell, not_whole(every(2, &[])));
        assert_eq!(shell.name_note_says(), NoteSays::Plain, "{asks:?}");
        now_known(&mut shell, not_whole(every(3, &[(40, name)])));
        assert_eq!(shell.name_note_says(), NoteSays::Shared, "{asks:?}");
        let op = held(&mut shell, asks);
        moved(&mut shell, over(op));
        acts(&mut shell, asks);
    }
}

/// `known`, with every name said to imitate a reserved one.
fn all_imitate(mut known: KnownNames) -> KnownNames {
    let other = [&mut known.requests, &mut known.found];
    for one in other.into_iter().flatten().chain(&mut known.contacts) {
        one.shown = ContactName::of_another(one.shown.text().to_owned(), true);
    }
    known
}

#[test]
fn another_answer_on_what_a_name_imitates_takes_no_warning_and_no_held_press_away() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[]);
        now_known(&mut shell, all_imitate(every(2, &[(40, name)])));
        assert_eq!(shell.name_note_says(), NoteSays::Shared, "{asks:?}");
        held(&mut shell, asks);
    }
}

#[test]
fn a_second_name_beside_the_one_that_was_there_holds_the_press_too() {
    let mut shell = open(Asks::DeleteContact, &[(40, "Ada")]);
    names(&mut shell, 2, &[(40, "Ada"), (41, "Ada")]);
    held(&mut shell, Asks::DeleteContact);
}

#[test]
fn a_stranger_or_the_own_name_holds_nothing() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[]);
        let mut known = every(2, &[]);
        known.requests.push(one(50, name));
        known.found.push(one(51, name));
        known.own = Some(one(52, name));
        now_known(&mut shell, known);
        assert_eq!(shell.name_note_says(), NoteSays::Plain, "{asks:?}");
        acts(&mut shell, asks);
    }
}

#[test]
fn a_loop_of_renames_holds_one_press_and_stops_nothing() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[]);
        for version in 2..12 {
            let now = if version % 2 == 0 { name } else { "Zoe" };
            names(&mut shell, version, &[(40, now)]);
        }
        // It went away again: what was said stays.
        assert_eq!(shell.name_note_says(), NoteSays::Shared, "{asks:?}");
        let op = held(&mut shell, asks);
        for version in 12..22_u8 {
            names(&mut shell, version.into(), &[(version + 40, name)]);
        }
        assert_eq!(shell.held_wait(), Some(op), "{asks:?}");
        moved(&mut shell, over(op));
        names(&mut shell, 30, &[(40, name), (41, name), (42, name)]);
        acts(&mut shell, asks);
    }
}

#[test]
fn a_call_that_fails_after_the_held_press_is_not_held_again() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[]);
        names(&mut shell, 2, &[(40, name)]);
        let op = held(&mut shell, asks);
        moved(&mut shell, over(op));
        let op = acts(&mut shell, asks);
        moved(&mut shell, failed(asks, op));
        names(&mut shell, 3, &[(40, name), (41, name)]);
        acts(&mut shell, asks);
    }
}

#[test]
fn a_name_that_comes_while_the_call_runs_holds_the_next_try() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut shell = open(asks, &[]);
        let op = acts(&mut shell, asks);
        names(&mut shell, 2, &[(40, name)]);
        // The call goes on: a press is refused as ever, and holds nothing.
        assert_eq!(refused(&mut shell, user(action(asks))), Refusal::Busy);
        moved(&mut shell, failed(asks, op));
        held(&mut shell, asks);
    }
}

#[test]
fn the_name_that_counts_is_the_one_the_question_shows() {
    // Ada is called "Zoe" since, and another contact took her name.
    let mut shell = open(Asks::DeleteContact, &[]);
    names(&mut shell, 2, &[(1, "Zoe")]);
    assert_eq!(shell.name_note_says(), NoteSays::Plain);
    names(&mut shell, 3, &[(1, "Zoe"), (40, "Zoe")]);
    assert_eq!(shell.name_note_says(), NoteSays::Plain);
    names(&mut shell, 4, &[(1, "Zoe"), (40, "Ada")]);
    assert_eq!(shell.name_note_says(), NoteSays::Shared);
    held(&mut shell, Asks::DeleteContact);
}

#[test]
fn texts_made_with_other_numbers_are_not_compared_and_the_note_stays() {
    // The double makes one text of a name whatever the numbers are, so only the
    // count of them can keep "Ada" of the question from "Ada" of the contact.
    let other_numbers = |version, others: &[(u8, &str)]| KnownNames {
        numbers: 1,
        ..every(version, others)
    };
    let come = [(1, "Zoe"), (40, "Ada")];
    let mut plain = open(Asks::DeleteContact, &[]);
    now_known(&mut plain, other_numbers(2, &come));
    assert_eq!(plain.name_note_says(), NoteSays::Plain);
    let mut shared = open(Asks::DeleteContact, &[(41, "Ada")]);
    now_known(&mut shared, other_numbers(2, &come));
    assert_eq!(shared.name_note_says(), NoteSays::Shared);
    acts(&mut shared, Asks::DeleteContact);

    // The contact shows that name again: its new texts are compared.
    now_known(&mut plain, other_numbers(3, &[(40, "Ada")]));
    held(&mut plain, Asks::DeleteContact);
}

#[test]
fn a_question_that_opened_before_the_names_were_known_is_held_once_they_are() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    moved(&mut shell, user(UserEvent::DeletePressed));
    assert_eq!(shell.name_note_says(), NoteSays::Plain);
    names(&mut shell, 1, &[(40, "Ada")]);
    held(&mut shell, Asks::DeleteContact);
}

#[test]
fn the_way_out_and_the_lock_are_never_held() {
    for asks in EVERY {
        let (_, name) = about(asks);
        let mut came = open(asks, &[]);
        names(&mut came, 2, &[(40, name)]);
        let mut holds = came.clone();
        held(&mut holds, asks);
        for mut shell in [came, holds] {
            let mut locked = shell.clone();
            assert_eq!(
                moved(&mut locked, user(UserEvent::LockPressed)),
                ShellEffect::Lock
            );
            assert_eq!(locked.name_note, None);
            moved(&mut shell, user(cancel(asks)));
            assert_eq!(shell.name_note, None, "{asks:?}");
            assert_eq!(shell.held_wait(), None, "{asks:?}");
        }
    }
}

#[test]
fn the_end_of_the_wait_of_a_closed_question_changes_nothing_in_the_next_one() {
    let mut shell = open(Asks::DeleteContact, &[]);
    names(&mut shell, 2, &[(40, "Ada")]);
    let first = held(&mut shell, Asks::DeleteContact);
    moved(&mut shell, user(UserEvent::DeleteCancelled));
    assert_eq!(refused(&mut shell, over(first)), Refusal::Unexpected);

    moved(&mut shell, user(UserEvent::DeletePressed));
    assert_eq!(shell.name_note_says(), NoteSays::Shared);
    names(&mut shell, 3, &[(40, "Ada"), (41, "Ada")]);
    let second = held(&mut shell, Asks::DeleteContact);
    assert_ne!(first, second);
    assert_eq!(refused(&mut shell, over(first)), Refusal::Unexpected);
    assert_eq!(shell.held_wait(), Some(second));
    moved(&mut shell, over(second));
    acts(&mut shell, Asks::DeleteContact);
}

#[test]
fn the_wait_of_the_status_region_and_the_one_of_a_held_press_end_apart() {
    // A message is drawn in the open chat, so the region waits before the next.
    let mut shell = chatting(listed(), 1, page());
    names(&mut shell, 1, &[]);
    let received = ChatEvent::Received { from: key(1) };
    moved(&mut shell, ShellEvent::Runtime(received));
    let both = vec![
        line(0, Direction::Received, "hi", 0),
        line(1, Direction::Received, "you", 1),
    ];
    moved(
        &mut shell,
        port(PortAnswer::PageLoaded {
            with: key(1),
            older: None,
            answer: Ok(slice(both)),
        }),
    );
    let spoken = shell.spoken_wait().expect("the wait of the region");
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    names(&mut shell, 2, &[(40, "Ada")]);
    let press = held(&mut shell, Asks::DeleteHistory);
    assert_ne!(spoken, press);
    assert_eq!(shell.spoken_wait(), Some(spoken));

    // Neither end is the end of the other.
    assert_eq!(refused(&mut shell, over(spoken)), Refusal::Unexpected);
    let waited = |op| port(PortAnswer::Waited { op });
    assert_eq!(refused(&mut shell, waited(press)), Refusal::Unexpected);

    let mut region_first = shell.clone();
    moved(&mut region_first, waited(spoken));
    assert_eq!(region_first.spoken_wait(), None);
    assert_eq!(region_first.held_wait(), Some(press));
    moved(&mut shell, over(press));
    assert_eq!(shell.held_wait(), None);
    assert_eq!(shell.spoken_wait(), Some(spoken));
}

#[test]
fn delete_all_requests_names_nobody_and_is_never_held() {
    let mut shell = on_marta(RequestTrust::NotCompared);
    names(&mut shell, 1, &[]);
    moved(&mut shell, user(UserEvent::RequestDeleteAllPressed));
    names(&mut shell, 2, &[(40, "Marta")]);
    assert_eq!(shell.name_note, None);
    let effect = moved(&mut shell, user(UserEvent::RequestConfirmed));
    assert!(
        matches!(effect, ShellEffect::DeleteAllRequests { .. }),
        "{effect:?}"
    );
}
