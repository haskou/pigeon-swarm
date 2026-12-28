// SPDX-License-Identifier: AGPL-3.0-only
//! The page of an app that opens while its node is away: what this device keeps
//! shows, and nothing says that it is empty before it was read.

use super::{Run, held, say};
use crate::model::shell::strings;
use crate::model::shell::{Link, Shell};
use crate::port::chat::{ChatEvent, ContactPage, Direction, LinkState, ListFault, StartFault};
use crate::port::doubles::chat::{
    ChatCall, ChatScript, Waits, contact, line, me, request, request_list, slice,
};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{ShellControl, row_form};
use crate::text::requests::entry;
use crate::text::shell::{home, side};

/// A runtime whose node is away, on a device that keeps Ada.
fn away() -> ChatScript {
    ChatScript {
        start: Err(StartFault::Unreachable),
        contacts: Ok(ContactPage {
            rows: vec![contact(1, "Ada")],
            unreadable: 0,
            more: None,
        }),
        ..held()
    }
}

fn drawn(script: ChatScript) -> Run {
    Run::with(Shell::new(), script, Some(Tier::SystemLogin))
}

/// The three texts that say there is nothing.
fn empty_texts() -> [String; 3] {
    [
        say(side::NO_CHATS),
        say(home::QUIET_TITLE),
        format!("<bdi>{}</bdi>", say(side::NO_OWN_NAME)),
    ]
}

#[test]
fn with_the_node_away_the_chats_the_name_and_the_reason_show() {
    let mut run = drawn(away());
    let html = run.html();
    assert_eq!(run.model().link, Link::OpenFailed(StartFault::Unreachable));
    assert!(html.contains("<bdi>Ada</bdi>"), "{html}");
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    let notice = strings::start_fault(StartFault::Unreachable);
    assert_eq!(html.matches(&say(notice.title)).count(), 1, "{html}");
    assert!(html.contains(">Try again</button>"), "{html}");
    for text in empty_texts() {
        assert!(!html.contains(&text), "{text}: {html}");
    }

    // A chat opens with its stored messages.
    run.chat.rewrite(|script| {
        script.page = Ok(slice(vec![line(0, Direction::Received, "kept here", 0)]));
    });
    assert!(run.page.submit(&row_form(0), &[]));
    assert!(run.html().contains("kept here"), "{}", run.html());
}

#[test]
fn nothing_says_that_there_is_nothing_before_the_store_was_read() {
    let html = Run::with(
        Shell::new(),
        ChatScript {
            waits: Waits::Stored,
            ..away()
        },
        Some(Tier::SystemLogin),
    )
    .html();
    for text in empty_texts() {
        assert!(!html.contains(&text), "{text}: {html}");
    }
}

#[test]
fn a_store_that_was_read_and_holds_nothing_says_so_with_the_node_away() {
    let mut nobody = me("x", "sam");
    nobody.name = None;
    nobody.username = None;
    let html = drawn(ChatScript {
        contacts: Ok(ContactPage::default()),
        person: Some(nobody),
        ..away()
    })
    .html();
    for text in empty_texts() {
        assert!(html.contains(&text), "{text}: {html}");
    }
}

#[test]
fn a_list_that_could_not_be_read_says_that_and_not_that_there_is_nothing() {
    let html = drawn(ChatScript {
        contacts: Err(ListFault::Store),
        ..away()
    })
    .html();
    assert!(html.contains(&say(side::CONTACTS_FAULT)), "{html}");
    assert!(!html.contains(&say(side::NO_CHATS)), "{html}");
    assert!(!html.contains(&say(home::QUIET_TITLE)), "{html}");
}

#[test]
fn the_message_requests_show_with_the_node_away_and_are_read_once_more_when_it_is_back() {
    let keeps_one = || ChatScript {
        requests: Ok(request_list(vec![request(11, Some("Marta"), 1000)])),
        ..away()
    };
    let reads = |run: &Run| {
        let calls = run.chat.calls();
        calls
            .iter()
            .filter(|call| **call == ChatCall::Requests)
            .count()
    };
    let mut run = drawn(keeps_one());
    assert_eq!(run.model().link, Link::OpenFailed(StartFault::Unreachable));
    assert_eq!(reads(&run), 1);
    assert!(run.html().contains(">1 waiting</span>"), "{}", run.html());
    assert!(run.html().contains(&say(entry::TITLE)), "{}", run.html());
    assert!(run.press(ShellControl::Requests));
    assert!(run.html().contains("<bdi>Marta</bdi>"), "{}", run.html());

    let run = drawn(ChatScript {
        events: [ChatEvent::Opened(Ok(()))].into(),
        ..keeps_one()
    });
    assert_eq!(run.model().link, Link::Open(LinkState::Connected));
    assert_eq!(reads(&run), 2);
    assert!(run.html().contains(">1 waiting</span>"), "{}", run.html());
}

#[test]
fn the_notice_goes_when_the_runtime_opened_the_account_by_itself() {
    let run = drawn(ChatScript {
        events: [ChatEvent::Opened(Ok(()))].into(),
        ..away()
    });
    let html = run.html();
    assert_eq!(run.model().link, Link::Open(LinkState::Connected));
    let notice = strings::start_fault(StartFault::Unreachable);
    assert!(!html.contains(&say(notice.title)), "{html}");
    assert!(html.contains("<bdi>Ada</bdi>"), "{html}");
    assert!(
        ShellControl::RetryStart
            .form()
            .is_some_and(|form| !html.contains(form))
    );
}
