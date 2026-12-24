// SPDX-License-Identifier: AGPL-3.0-only
//! What this device keeps is read before the node is asked, and stays when the
//! node is away.

use std::sync::Arc;

use super::link::started;
use super::{moved, port, refused, reload, report, user};
use crate::model::shell::{
    Kept, Link, Main, PortAnswer, Refusal, Removal, Shell, ShellEffect, ShellEvent, Stored,
    Subject, UserEvent,
};
use crate::port::chat::{
    AccountKey, ChatEvent, ChatPage, ContactPage, Direction, LinkState, ListFault, Me, RequestLine,
    RequestList, StartFault, StartReport,
};
use crate::port::doubles::chat::{chat_row, contact, me, request, request_list};

/// The answer that this device keeps `rows`, of the person `me`, and no
/// message request.
fn kept(me: Option<Me>, rows: &[(u8, &str)]) -> ShellEvent {
    stored(me, Ok(page(rows)), Ok(ChatPage::default()))
}

/// The answer that this device keeps the message requests `requests`, of the
/// person `me`.
fn kept_requests(me: Option<Me>, requests: Result<RequestList, ListFault>) -> ShellEvent {
    let kept = Kept {
        me,
        names: Arc::default(),
        contacts: Ok(page(&[])),
        chats: Ok(ChatPage::default()),
        requests,
    };
    port(PortAnswer::StoredRead(Box::new(kept)))
}

/// A whole list of the contacts `rows`.
fn page(rows: &[(u8, &str)]) -> ContactPage {
    ContactPage {
        rows: rows.iter().map(|(key, name)| contact(*key, name)).collect(),
        unreadable: 0,
        more: None,
    }
}

/// A shell whose store was read and whose open found no node.
fn away() -> Shell {
    let mut shell = Shell::new();
    let answer = kept(Some(me("Sam Rivera", "sam")), &[(1, "Ada"), (2, "Bruno")]);
    assert_eq!(moved(&mut shell, answer), ShellEffect::Start);
    let failed = started(Err(StartFault::Unreachable));
    assert_eq!(moved(&mut shell, failed), ShellEffect::None);
    shell
}

fn opened(answer: Result<(), StartFault>) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::Opened(answer))
}

#[test]
fn the_store_is_read_before_the_node_is_asked() {
    assert_eq!(Shell::first_effect(), ShellEffect::ReadStored);
    let mut shell = Shell::new();
    assert_eq!(shell.stored, Stored::Reading);
    let answer = kept(Some(me("Sam Rivera", "sam")), &[(1, "Ada")]);
    assert_eq!(moved(&mut shell, answer), ShellEffect::Start);
    assert_eq!(shell.link, Link::Opening);
    assert_eq!(shell.me, Some(me("Sam Rivera", "sam")));
    assert_eq!(shell.contacts.rows, [contact(1, "Ada")]);
}

#[test]
fn an_open_that_finds_no_node_keeps_the_person_and_the_chats() {
    let mut shell = away();
    assert_eq!(shell.link, Link::OpenFailed(StartFault::Unreachable));
    assert_eq!(shell.me, Some(me("Sam Rivera", "sam")));
    assert_eq!(shell.contacts.rows.len(), 2);
    let ada = contact(1, "Ada").account;
    let effect = moved(&mut shell, user(UserEvent::ChatPressed(ada)));
    assert_eq!(
        effect,
        ShellEffect::LoadPage {
            with: ada,
            older: None
        }
    );
}

#[test]
fn the_lists_are_known_to_be_empty_only_once_both_were_read() {
    let mut shell = Shell::new();
    assert!(!shell.lists_known());
    assert!(!shell.column().known);
    moved(&mut shell, started(Err(StartFault::Unreachable)));
    assert!(!shell.lists_known());

    let mut read = Shell::new();
    moved(&mut read, kept(None, &[]));
    assert!(read.lists_known());
    assert!(read.column().known);

    for (contacts, chats) in [
        (Err(ListFault::Store), Ok(ChatPage::default())),
        (Ok(page(&[])), Err(ListFault::Store)),
    ] {
        let mut shell = Shell::new();
        let answer = stored(None, contacts, chats);
        assert_eq!(moved(&mut shell, answer), ShellEffect::Start);
        assert!(!shell.lists_known());
    }
}

#[test]
fn the_runtime_that_opened_the_account_by_itself_connects_the_shell_as_it_stands() {
    let mut shell = away();
    let ada = contact(1, "Ada").account;
    moved(&mut shell, user(UserEvent::ChatPressed(ada)));
    let before = shell.clone();
    let effect = moved(&mut shell, opened(Ok(())));
    // Only the message requests are read again.
    assert_eq!(effect, ShellEffect::LoadRequests { op: super::op(0) });
    let (connected, _) = Shell {
        link: Link::Open(LinkState::Connected),
        ..before
    }
    .reading_requests();
    assert_eq!(shell, connected);
    // From here on the inbox loop tells the link.
    let event = ShellEvent::Runtime(ChatEvent::Link(LinkState::Unreachable));
    moved(&mut shell, event);
    assert_eq!(shell.link, Link::Open(LinkState::Unreachable));
}

#[test]
fn a_person_that_could_not_be_read_is_read_again_once_the_account_is_open() {
    let mut shell = Shell::new();
    moved(&mut shell, kept(None, &[]));
    moved(&mut shell, started(Err(StartFault::Unreachable)));
    assert_eq!(moved(&mut shell, opened(Ok(()))), ShellEffect::ReadStored);
    let answer = kept(Some(me("Sam Rivera", "sam")), &[]);
    // The account is open: it is not opened again.
    assert_eq!(moved(&mut shell, answer), ShellEffect::None);
    assert_eq!(shell.me, Some(me("Sam Rivera", "sam")));
}

#[test]
fn a_node_that_is_back_and_refuses_shows_its_own_fault() {
    let mut shell = away();
    moved(&mut shell, opened(Err(StartFault::Refused)));
    assert_eq!(shell.link, Link::OpenFailed(StartFault::Refused));
}

#[test]
fn an_open_by_itself_during_a_press_connects_and_the_late_answer_is_dropped() {
    let mut shell = away();
    let pressed = moved(&mut shell, user(UserEvent::RetryStartPressed));
    assert_eq!(pressed, ShellEffect::Start);
    // A fault is told by the answer of the press.
    let failed = opened(Err(StartFault::Refused));
    assert_eq!(refused(&mut shell, failed), Refusal::Unexpected);
    moved(&mut shell, opened(Ok(())));
    assert_eq!(shell.link, Link::Open(LinkState::Connected));
    assert_eq!(
        refused(&mut shell, started(Ok(report()))),
        Refusal::Unexpected
    );
    assert_eq!(refused(&mut shell, opened(Ok(()))), Refusal::Unexpected);
}

#[test]
fn an_account_that_cannot_open_is_not_opened_by_a_late_event() {
    for fault in [StartFault::DeviceRemoved, StartFault::Closed] {
        let mut shell = Shell::new();
        moved(&mut shell, started(Err(fault)));
        assert_eq!(refused(&mut shell, opened(Ok(()))), Refusal::Unexpected);
    }
}

#[test]
fn the_answer_of_the_open_keeps_the_open_chat_and_the_rows_read_further() {
    let mut shell = away();
    let bruno = contact(2, "Bruno").account;
    moved(&mut shell, user(UserEvent::ChatPressed(bruno)));
    moved(&mut shell, user(UserEvent::RetryStartPressed));
    // The first page holds fewer rows than the person read.
    let answer = StartReport {
        contacts: page(&[(1, "Ada")]),
        ..report()
    };
    let effect = moved(&mut shell, started(Ok(answer)));
    assert_eq!(effect, reload(&shell));
    assert_eq!(shell.contacts.rows.len(), 2);
    assert!(matches!(&shell.main, Main::Conversation(chat) if chat.with == bruno));
}

/// The chats with the contacts `rows`, each with one message.
fn chats(rows: &[(u8, &str)]) -> ChatPage {
    ChatPage {
        rows: rows
            .iter()
            .map(|(key, name)| chat_row(contact(*key, name), Direction::Received, "hi", 0))
            .collect(),
        ..ChatPage::default()
    }
}

/// The answer of the store, for the person `me`.
fn stored(
    me: Option<Me>,
    contacts: Result<ContactPage, ListFault>,
    chats: Result<ChatPage, ListFault>,
) -> ShellEvent {
    let kept = Kept {
        me,
        names: Arc::default(),
        contacts,
        chats,
        requests: Ok(RequestList::default()),
    };
    port(PortAnswer::StoredRead(Box::new(kept)))
}

/// The accounts of the contacts and of the chats that `shell` shows.
fn shown(shell: &Shell) -> (Vec<AccountKey>, Vec<AccountKey>) {
    (
        shell.contacts.rows.iter().map(|row| row.account).collect(),
        shell
            .chats
            .rows
            .iter()
            .map(|row| row.contact.account)
            .collect(),
    )
}

/// Answers the reads that `effect` starts, until none is asked for: the store
/// holds `rows` now, and no message request.
fn read_again(shell: &mut Shell, effect: ShellEffect, rows: &[(u8, &str)]) {
    let mut effect = effect;
    for _ in 0..8 {
        let answer = if matches!(effect, ShellEffect::LoadContacts { .. }) {
            PortAnswer::ContactsLoaded(Ok(page(rows)))
        } else if matches!(effect, ShellEffect::LoadChats { .. }) {
            PortAnswer::ChatsLoaded(Ok(chats(rows)))
        } else if let ShellEffect::LoadRequests { op } = effect {
            let answer = Ok(RequestList::default());
            PortAnswer::RequestsLoaded { op, answer }
        } else {
            assert_eq!(effect, ShellEffect::None);
            return;
        };
        effect = moved(shell, port(answer));
    }
    panic!("the lists are read without end");
}

#[test]
fn a_list_that_failed_once_is_read_again_when_the_account_opens() {
    let rows = [(1, "Ada")];
    let person = || Some(me("Sam Rivera", "sam"));
    for (contacts, of_chats) in [
        (Err(ListFault::Store), Ok(chats(&rows))),
        (Ok(page(&rows)), Err(ListFault::Store)),
    ] {
        // By itself, and by a press.
        for by_itself in [true, false] {
            let mut shell = Shell::new();
            let answer = stored(person(), contacts.clone(), of_chats.clone());
            assert_eq!(moved(&mut shell, answer), ShellEffect::Start);
            let effect = if by_itself {
                moved(&mut shell, started(Err(StartFault::Unreachable)));
                moved(&mut shell, opened(Ok(())))
            } else {
                moved(&mut shell, started(Ok(report())))
            };
            assert_eq!(effect, reload(&shell), "by itself: {by_itself}");
            read_again(&mut shell, effect, &rows);
            assert!(shell.lists_known(), "by itself: {by_itself}");
            assert_eq!(shown(&shell).0, [contact(1, "Ada").account]);
            assert_eq!(shown(&shell).1, [contact(1, "Ada").account]);
        }
    }
}

#[test]
fn a_second_read_of_the_store_that_fails_keeps_the_rows() {
    let rows = [(1, "Ada"), (2, "Bruno")];
    let mut shell = Shell::new();
    moved(&mut shell, stored(None, Ok(page(&rows)), Ok(chats(&rows))));
    moved(&mut shell, started(Err(StartFault::Unreachable)));
    let before = shown(&shell);
    for (contacts, of_chats) in [
        (Err(ListFault::Store), Err(ListFault::Store)),
        (Err(ListFault::Store), Ok(chats(&rows[..1]))),
        (Ok(page(&rows[..1])), Err(ListFault::Store)),
    ] {
        let mut shell = shell.clone();
        assert_eq!(moved(&mut shell, opened(Ok(()))), ShellEffect::ReadStored);
        let effect = moved(&mut shell, stored(None, contacts, of_chats));
        assert_eq!(shown(&shell), before);
        assert_eq!(effect, reload(&shell));
    }
}

#[test]
fn a_late_report_brings_no_deleted_contact_and_no_old_alias_back() {
    let rows = [(1, "Ada"), (2, "Bruno")];
    let mut shell = Shell::new();
    let person = Some(me("Sam Rivera", "sam"));
    let answer = stored(person, Ok(page(&rows)), Ok(chats(&rows)));
    assert_eq!(moved(&mut shell, answer), ShellEffect::Start);
    // While the account opens, Ada is deleted and Bruno gets an alias.
    let ada = contact(1, "Ada").account;
    let op = super::op(7);
    shell.removal = Some(Removal::Deleting {
        with: Subject::of(&contact(1, "Ada")),
        op,
    });
    let gone = port(PortAnswer::ContactDeleted {
        op,
        with: ada,
        answer: Ok(()),
    });
    let effect = moved(&mut shell, gone);
    let now = [(2, "Bru")];
    let late = || {
        started(Ok(StartReport {
            contacts: page(&rows),
            chats: Ok(Box::new(chats(&rows))),
            ..report()
        }))
    };

    // The report comes before the list was read again, or after it.
    let mut early = shell.clone();
    let of_chats = moved(&mut early, late());
    assert!(!early.holds(ada));
    // What that read gives may be older than the report: it is read once more.
    let answer = port(PortAnswer::ContactsLoaded(Ok(page(&rows))));
    let once_more = moved(&mut early, answer);
    assert!(!early.holds(ada));
    read_again(&mut early, once_more, &now);
    read_again(&mut early, of_chats, &now);

    read_again(&mut shell, effect, &now);
    let effect = moved(&mut shell, late());
    assert!(!shell.holds(ada));
    assert_eq!(shell.contacts.rows, [contact(2, "Bru")]);
    assert_eq!(effect, reload(&shell));
    read_again(&mut shell, effect, &now);
    for shell in [early, shell] {
        assert_eq!(shell.contacts.rows, [contact(2, "Bru")]);
        assert_eq!(shown(&shell).1, [contact(2, "Bru").account]);
        assert!(!shell.contacts.loading);
    }
}

#[test]
fn a_report_that_shows_what_is_shown_reads_no_list_again_but_the_requests() {
    let mut shell = Shell::new();
    moved(&mut shell, kept(None, &[(1, "Ada")]));
    let effect = moved(&mut shell, started(Ok(report())));
    assert_eq!(effect, ShellEffect::LoadRequests { op: super::op(0) });
    assert_eq!(shell.contacts.rows, report().contacts.rows);
}

#[test]
fn a_list_read_before_the_store_answered_wins_and_leaves_no_read_open() {
    let mut shell = Shell::new();
    // A message of a contact that is not in the list reads the list.
    let from = contact(2, "Bruno").account;
    let effect = moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Received { from }),
    );
    let rows = [(1, "Ada"), (2, "Bruno")];
    read_again(&mut shell, effect, &rows);
    let older = kept(None, &[(1, "Ada")]);
    assert_eq!(moved(&mut shell, older), ShellEffect::Start);
    assert_eq!(shell.contacts.rows.len(), 2);
    moved(&mut shell, started(Err(StartFault::Unreachable)));
    assert!(!shell.contacts.loading);
    assert!(!shell.chats.loading);
}

/// The message request of Marta.
fn marta() -> RequestLine {
    request(11, Some("Marta"), 1000)
}

/// A shell of the person `me` whose store holds Marta's request and whose open
/// found no node.
fn away_with_marta(me: Option<Me>) -> Shell {
    let mut shell = Shell::new();
    let answer = kept_requests(me, Ok(request_list(vec![marta()])));
    assert_eq!(moved(&mut shell, answer), ShellEffect::Start);
    moved(&mut shell, started(Err(StartFault::Unreachable)));
    shell
}

/// Answers the read of the requests that `effect` must be with `rows`.
#[track_caller]
fn requests_read(shell: &mut Shell, effect: &ShellEffect, rows: Vec<RequestLine>) -> ShellEffect {
    let ShellEffect::LoadRequests { op } = *effect else {
        panic!("the requests are not read: {effect:?}")
    };
    let answer = Ok(request_list(rows));
    moved(shell, port(PortAnswer::RequestsLoaded { op, answer }))
}

#[test]
fn the_stored_requests_show_with_the_node_away_and_are_read_once_more_after_the_open() {
    let mut shell = away_with_marta(Some(me("Sam Rivera", "sam")));
    assert_eq!(shell.link, Link::OpenFailed(StartFault::Unreachable));
    assert_eq!(shell.requests.rows(), [marta()]);
    assert_eq!(shell.requests.waiting(), Some(1));

    let effect = moved(&mut shell, opened(Ok(())));
    // The rows stay while they are read again.
    assert_eq!(shell.requests.rows(), [marta()]);
    let newer = request(12, None, 2000);
    let next = requests_read(&mut shell, &effect, vec![newer.clone(), marta()]);
    assert_eq!(next, ShellEffect::None);
    assert_eq!(shell.requests.rows(), [newer, marta()]);
    assert_eq!(shell.requests.again, None);
}

#[test]
fn a_read_of_the_store_after_the_open_never_replaces_the_requests() {
    let person = || Some(me("Sam Rivera", "sam"));
    let newer = request(12, None, 2000);
    for (answer, again) in [
        (Ok(request_list(vec![marta()])), false),
        (Ok(request_list(vec![newer.clone()])), true),
        (Err(ListFault::Store), true),
    ] {
        // The person could not be read, so the store is read once more.
        let mut shell = away_with_marta(None);
        assert_eq!(moved(&mut shell, opened(Ok(()))), ShellEffect::ReadStored);
        let effect = moved(&mut shell, kept_requests(person(), answer));
        assert_eq!(shell.requests.rows(), [marta()]);
        assert_eq!(shell.requests.fault, None);
        if again {
            let next = requests_read(&mut shell, &effect, vec![newer.clone()]);
            assert_eq!(next, ShellEffect::None);
            assert_eq!(shell.requests.rows(), std::slice::from_ref(&newer));
        } else {
            assert_eq!(effect, ShellEffect::None);
        }
    }
}

#[test]
fn requests_that_wait_for_the_lists_are_read_once_after_them() {
    let mut shell = Shell::new();
    let kept = Kept {
        me: Some(me("Sam Rivera", "sam")),
        names: Arc::default(),
        contacts: Err(ListFault::Store),
        chats: Ok(ChatPage::default()),
        requests: Err(ListFault::Store),
    };
    let answer = port(PortAnswer::StoredRead(Box::new(kept)));
    moved(&mut shell, answer);
    assert_eq!(shell.requests.fault, Some(ListFault::Store));
    moved(&mut shell, started(Err(StartFault::Unreachable)));
    let mut effect = moved(&mut shell, opened(Ok(())));
    assert_eq!(effect, reload(&shell));
    effect = moved(
        &mut shell,
        port(PortAnswer::ContactsLoaded(Ok(page(&[(1, "Ada")])))),
    );
    effect = requests_read(&mut shell, &effect, vec![marta()]);
    assert_eq!(shell.requests.rows(), [marta()]);
    assert_eq!(shell.requests.fault, None);
    // Nothing but the chats is left to read.
    assert!(!matches!(effect, ShellEffect::LoadRequests { .. }));
    read_again(&mut shell, effect, &[(1, "Ada")]);
    assert_eq!(shell.requests.rows(), [marta()]);
}
