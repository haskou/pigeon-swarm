// SPDX-License-Identifier: AGPL-3.0-only
//! The name of a contact on this device: the name the user gave it leads in
//! every place that names the contact, and the name the contact chose comes
//! back everywhere when the name of the user is removed. The rule is the one
//! of the list the shell is handed (`ContactLine::name`), so each place is
//! checked once with a name of the user's own and once without.

use super::conversation::{chatting, read};
use super::details::details;
use super::{Run, held, open_with};
use crate::model::shell::{
    AddFlow, AddPhase, Check, Details, Main, Number, Shell, ShellEvent, Way,
};
use crate::port::chat::{
    ChatEvent, ContactLine, ContactName, ContactPage, Direction, KnownNames, Trust,
};
use crate::port::doubles::chat::{ChatScript, added, contact, key, line, me, names_of, slice};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::ShellControl;

/// Ada (1), under "Mum" when `named`, with the name she chose beside it.
fn ada(named: bool) -> ContactLine {
    if named {
        ContactLine {
            name: ContactName::chosen("Mum".to_owned()),
            chosen: Some(ContactName::chosen("Ada".to_owned())),
            ..contact(1, "x")
        }
    } else {
        contact(1, "Ada")
    }
}

/// The name each place must show, and the one it must not.
fn names(named: bool) -> (&'static str, &'static str) {
    if named {
        ("Mum", "Ada")
    } else {
        ("Ada", "Mum")
    }
}

/// The conversation with Ada (1) holding one message from her.
fn talking(named: bool) -> Shell {
    chatting(
        ada(named),
        read(vec![line(0, Direction::Received, "Hi Sam", 0)]),
    )
}

/// The details of Ada (1).
fn on_details(named: bool) -> Shell {
    let mut shell = details(Trust::NotVerified, Number::Hidden, Check::Idle);
    shell.contacts.rows = vec![ada(named)];
    shell
}

#[test]
fn the_chats_column_names_the_contact_by_the_name_of_the_user_first() {
    for named in [true, false] {
        let (shown, other) = names(named);
        let html = Run::at(talking(named)).html();
        let row = format!("<span class=\"chat-row-name\"><bdi>{shown}</bdi></span>");
        assert!(html.contains(&row), "{named}: {html}");
        assert!(
            !html.contains(&format!("<bdi>{other}</bdi>")),
            "{named}: {html}"
        );
    }
}

#[test]
fn the_chat_header_the_sender_line_and_the_intro_name_the_contact_the_same_way() {
    for named in [true, false] {
        let (shown, other) = names(named);
        let html = Run::at(talking(named)).html();
        let header = format!("<h2 id=\"chat-name\" class=\"chat-name\"><bdi>{shown}</bdi></h2>");
        assert!(html.contains(&header), "{named}: {html}");
        let sender = "<span class=\"message-name\" style=\"color:";
        let at = html.find(sender).expect("a sender line");
        let line = &html[at..html[at..]
            .find("</span>")
            .map_or(html.len(), |end| at + end)];
        assert!(
            line.contains(&format!("<bdi>{shown}</bdi>")),
            "{named}: {line}"
        );
        assert!(
            !html.contains(&format!("<bdi>{other}</bdi>")),
            "{named}: {html}"
        );
    }
}

#[test]
fn the_chats_to_pick_from_when_deleting_a_history_name_the_contact_the_same_way() {
    for named in [true, false] {
        let (shown, other) = names(named);
        let mut run = Run::at(on_details(named));
        assert!(run.press(ShellControl::EraseThis));
        let html = run.html();
        let dialog = &html[html.find("role=\"dialog\"").expect("a dialog")..];
        assert!(
            dialog.contains(&format!("<bdi>{shown}</bdi>")),
            "{named}: {dialog}"
        );
        assert!(
            !dialog.contains(&format!("<bdi>{other}</bdi>")),
            "{named}: {dialog}"
        );
    }
}

#[test]
fn the_card_of_a_contact_just_added_names_it_the_same_way() {
    for named in [true, false] {
        let (shown, other) = names(named);
        let mut shell = open_with(me("Sam", "sam"), vec![ada(named)], 0);
        let mut one = added(1, "x");
        one.contact = ada(named);
        shell.add = Some(AddFlow {
            way: Way::Username,
            phase: AddPhase::Added {
                added: one,
                check: Check::Idle,
            },
            compared: false,
        });
        let html = Run::at(shell).html();
        assert!(
            html.contains(&format!("<h3 class=\"who-name\"><bdi>{shown}</bdi></h3>")),
            "{named}: {html}"
        );
        // Under an alias the name the contact chose has a label of its own.
        let chosen = format!("Name without your alias</span> <bdi>{other}</bdi>");
        assert_eq!(html.contains(&chosen), named, "{named}: {html}");
        assert_eq!(
            html.matches(&format!("<bdi>{other}</bdi>")).count(),
            usize::from(named),
            "{named}: {html}"
        );
    }
}

#[test]
fn removing_the_name_of_the_user_brings_the_name_the_contact_chose_back_everywhere() {
    let script = ChatScript {
        contacts: Ok(ContactPage {
            rows: vec![ada(false)],
            unreadable: 0,
            more: None,
        }),
        page: Ok(slice(vec![line(0, Direction::Received, "Hi Sam", 0)])),
        ..held()
    };
    let mut start = on_details(true);
    *start.main_mut() = Main::Contact(Details::of(key(1)));
    let mut run = Run::with(start, script, Some(Tier::SystemLogin));
    let html = run.html();
    assert!(html.contains("<span class=\"chat-row-name\"><bdi>Mum</bdi></span>"));
    assert!(run.press(ShellControl::RemoveAlias));
    assert!(run.press(ShellControl::SendMessage));
    // The backend tells the names again after that.
    let known = KnownNames {
        version: 2,
        ..(*names_of(&[ada(false)])).clone()
    };
    run.apply(ShellEvent::Runtime(ChatEvent::NamesChanged(known.into())));
    let html = run.html();
    for place in [
        "<span class=\"chat-row-name\"><bdi>Ada</bdi></span>",
        "<h2 id=\"chat-name\" class=\"chat-name\"><bdi>Ada</bdi></h2>",
    ] {
        assert!(html.contains(place), "{place}: {html}");
    }
    let sender = html
        .find("<span class=\"message-name\"")
        .expect("a sender line");
    assert!(html[sender..].starts_with("<span class=\"message-name\" style=\"color:"));
    assert!(html[sender..].contains("<bdi>Ada</bdi></span>"), "{html}");
    assert!(!html.contains("Mum"), "{html}");
}
