// SPDX-License-Identifier: AGPL-3.0-only
//! What each control of the shell does, through a real submit of its form;
//! and what the events of the runtime do to the page.

use std::collections::VecDeque;

use super::{Run, held, open, open_with, open_with_two, report, say, unpublished, with_more};
use crate::model::shell::strings;
use crate::model::shell::{Conversation, Link, Main, Shell};
use crate::port::chat::{
    ChatEvent, ContactPage, ContactsCursor, LinkState, MessageText, StartFault,
};
use crate::port::doubles::chat::{ChatCall, ChatScript, contact, me};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{ShellControl, row_form};
use crate::text::shell::side;

/// Presses `control` and checks that it changed nothing: the page, the model
/// and the calls of the port are as before, and the page did not navigate.
#[track_caller]
pub(super) fn assert_does_nothing(run: &mut Run, control: ShellControl) {
    let (html, model, calls) = (run.html(), run.model(), run.chat.calls());
    assert!(run.press(control), "the submit must not leave the page");
    assert_eq!(run.html(), html);
    assert_eq!(run.model(), model);
    assert_eq!(run.chat.calls(), calls);
}

fn failed(fault: StartFault) -> Shell {
    let mut shell = Shell::new();
    shell.link = Link::OpenFailed(fault);
    shell
}

#[test]
fn the_shell_opens_the_account_once_when_it_is_first_drawn() {
    let run = Run::new();
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::Chats(None, 0),
            ChatCall::OwnPerson,
            ChatCall::KnownNames,
            ChatCall::Contacts(None, 0),
            ChatCall::Requests,
            ChatCall::Start,
            ChatCall::Requests,
            ChatCall::NextEvent
        ]
    );
    assert_eq!(run.model().link, Link::Open(LinkState::Connected));
    assert_eq!(run.model().me, Some(me("Sam Rivera", "sam")));
}

#[test]
fn a_shell_that_is_open_already_does_not_open_again() {
    let run = Run::at(open());
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent]);
}

#[test]
fn the_contacts_the_open_read_are_rows_at_once() {
    let start = report(me("Sam Rivera", "sam"), vec![contact(1, "Ada")]);
    let script = ChatScript {
        contacts: Ok(start.contacts.clone()),
        start: Ok(start),
        hold: true,
        ..ChatScript::opened()
    };
    let run = Run::with(Shell::new(), script, Some(Tier::SystemLogin));
    assert!(run.html().contains("<bdi>Ada</bdi>"), "{}", run.html());
}

#[test]
fn home_shows_the_home() {
    let mut run = Run::at(open());
    assert!(run.press(ShellControl::Home));
    assert_eq!(*run.model().main(), Main::Home);
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent]);
}

#[test]
fn try_again_opens_the_account_once_more() {
    let mut run = Run::at(failed(StartFault::Unreachable));
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent]);
    assert!(run.press(ShellControl::RetryStart));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::Start, ChatCall::Requests]
    );
    assert_eq!(run.model().link, Link::Open(LinkState::Connected));
    assert!(
        run.html().contains("<span>Connected</span>"),
        "{}",
        run.html()
    );
}

#[test]
fn try_again_that_fails_again_keeps_the_new_fault() {
    let mut run = Run::with(
        failed(StartFault::Unreachable),
        ChatScript {
            start: Err(StartFault::Refused),
            hold: true,
            ..ChatScript::opened()
        },
        Some(Tier::SystemLogin),
    );
    assert!(run.press(ShellControl::RetryStart));
    assert_eq!(run.model().link, Link::OpenFailed(StartFault::Refused));
}

#[test]
fn publish_my_username_opens_the_page_of_the_username_and_reads_it() {
    let mut run = Run::at(open_with(unpublished(), vec![contact(1, "Ada")], 0));
    assert!(run.press(ShellControl::PublishUsername));
    assert!(run.model().username.open);
    // The own card belongs to the Account page, which opens under it.
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::OwnUsername,
            ChatCall::OwnCard
        ]
    );
}

#[test]
fn add_a_contact_new_message_and_share_open_the_add_flow_and_make_the_own_card() {
    // "Share my invite" opens the same flow: its column shows the own card.
    for control in [
        ShellControl::AddContact,
        ShellControl::NewMessage,
        ShellControl::ShareInvite,
    ] {
        let mut run = Run::at(open_with_two());
        assert!(run.press(control));
        assert!(run.model().add.is_some(), "{control:?}");
        assert_eq!(run.chat.calls(), [ChatCall::NextEvent, ChatCall::OwnCard]);
    }
}

#[test]
fn a_chat_row_opens_the_conversation_of_its_contact_and_reads_its_newest_page() {
    let mut run = Run::at(open_with_two());
    for (place, byte) in [(0, 1), (1, 2)] {
        assert!(run.page.submit(&row_form(place), &[]));
        let with = run.model().chat().map(Conversation::with);
        assert_eq!(with, Some(crate::port::doubles::chat::key(byte)));
    }
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::Page(crate::port::doubles::chat::key(1), None),
            ChatCall::OwnDevices,
            ChatCall::ContactDevices(crate::port::doubles::chat::key(1)),
            ChatCall::Page(crate::port::doubles::chat::key(2), None),
            ChatCall::OwnDevices,
            ChatCall::ContactDevices(crate::port::doubles::chat::key(2)),
        ]
    );
    let html = run.html();
    assert!(
        html.contains("<h2 id=\"chat-name\" class=\"chat-name\"><bdi>Bruno</bdi></h2>"),
        "{html}"
    );
    assert!(html.contains("class=\"chat-row open\""), "{html}");
}

#[test]
fn every_press_in_every_state_is_stopped_before_the_webview_navigates() {
    let mut presses = 0;
    for shell in [
        open(),
        open_with_two(),
        open_with(unpublished(), Vec::new(), 0),
        failed(StartFault::Refused),
        failed(StartFault::NotOpen),
    ] {
        for control in Run::at(shell.clone()).shown() {
            let mut run = Run::at(shell.clone());
            assert!(run.press(control), "{control:?} left the page");
            presses += 1;
        }
    }
    assert!(presses > 20, "{presses}");
}

#[test]
fn a_try_again_is_offered_only_where_a_new_open_can_help() {
    let run = Run::at(failed(StartFault::NotOpen));
    let form = ShellControl::RetryStart.form().unwrap_or_default();
    assert!(!run.page.shows_id(form), "{}", run.html());
}

#[test]
fn the_events_of_the_runtime_reach_the_page() {
    let script = ChatScript {
        events: VecDeque::from([
            ChatEvent::Unnamed {
                text: MessageText::new("who is this".to_owned()),
            },
            ChatEvent::Link(LinkState::Unreachable),
        ]),
        hold: true,
        ..ChatScript::opened()
    };
    let mut run = Run::with(Shell::new(), script, Some(Tier::SystemLogin));
    run.page.redraw();
    let html = run.html();
    assert_eq!(run.model().link, Link::Open(LinkState::Unreachable));
    assert!(
        html.contains(&say(strings::link_state(LinkState::Unreachable))),
        "{html}"
    );
    assert!(html.contains("<p dir=\"auto\">who is this</p>"), "{html}");
}

#[test]
fn the_notice_of_a_part_of_the_messages_goes_with_the_state() {
    for (last, shows) in [
        (LinkState::Partly, true),
        (LinkState::Unreachable, false),
        (LinkState::Connected, false),
    ] {
        let script = ChatScript {
            events: [LinkState::Partly, last].map(ChatEvent::Link).into(),
            hold: true,
            ..ChatScript::opened()
        };
        let mut run = Run::with(Shell::new(), script, Some(Tier::SystemLogin));
        run.page.redraw();
        let html = run.html();
        assert_eq!(run.model().link, Link::Open(last));
        assert_eq!(
            html.contains(&say(strings::PARTLY.title)),
            shows,
            "{last:?} {html}"
        );
    }
}

#[test]
fn a_message_from_a_sender_the_list_does_not_hold_reads_the_list() {
    let script = ChatScript {
        events: VecDeque::from([ChatEvent::Received {
            from: crate::port::doubles::chat::key(5),
        }]),
        contacts: Ok(crate::port::chat::ContactPage {
            rows: vec![contact(5, "Eve")],
            unreadable: 0,
            more: None,
        }),
        hold: true,
        ..held()
    };
    let mut run = Run::with(open(), script, Some(Tier::SystemLogin));
    run.page.redraw();
    let calls = run.chat.calls();
    assert!(
        matches!(
            calls.as_slice(),
            [
                ChatCall::NextEvent,
                ChatCall::Contacts(None, _),
                ChatCall::Chats(None, _),
                ChatCall::NextEvent
            ]
        ),
        "{calls:?}"
    );
    assert!(run.html().contains("<bdi>Eve</bdi>"), "{}", run.html());
}

#[test]
fn show_more_contacts_reads_the_page_after_the_rows_and_shows_its_rows_below_them() {
    let script = ChatScript {
        contacts: Ok(ContactPage {
            rows: vec![contact(3, "Chen")],
            unreadable: 0,
            more: None,
        }),
        ..held()
    };
    let mut run = Run::with(with_more(), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::MoreContacts));
    let cursor = ContactsCursor::new(1);
    assert!(
        run.chat
            .calls()
            .contains(&ChatCall::Contacts(Some(cursor), 0)),
        "{:?}",
        run.chat.calls()
    );
    let html = run.html();
    let (ada, chen) = (html.find("<bdi>Ada</bdi>"), html.find("<bdi>Chen</bdi>"));
    assert!(ada < chen && chen.is_some(), "{html}");
    // The list ends with that page: no link is left.
    assert!(!html.contains(&say(side::SHOW_MORE_CONTACTS)), "{html}");
    assert_eq!(run.model().contacts.more, None);
}
