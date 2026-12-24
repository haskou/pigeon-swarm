// SPDX-License-Identifier: AGPL-3.0-only
//! What the shell draws in each state.

use std::collections::BTreeSet;

use super::variants::{LINK_STATES, LIST_FAULTS, START_FAULTS};
use super::{Run, held, open, open_with, open_with_two, say, sheet, unpublished, with_more};
use crate::components::icon::IconName;
use crate::model::first_run::strings::{PASSWORD_ONLY_BANNER, UNKNOWN_PROTECTION_BANNER};
use crate::model::shell::link::can_retry;
use crate::model::shell::strings;
use crate::model::shell::{Link, LocalLine, Shell};
use crate::port::chat::{LinkState, ListFault, MessageText, StartFault};
use crate::port::doubles::chat::{ChatCall, ChatScript, Waits, contact, me};
use crate::port::first_run::Tier;
use crate::test_probes::{
    assert_only_user_colours, assert_takes_nothing_from_outside, classes_of, has_rule_for,
    marked_parts,
};
use crate::text::common::words;
use crate::text::shell::{home, side};

fn failed(fault: StartFault) -> Shell {
    let mut shell = Shell::new();
    shell.link = Link::OpenFailed(fault);
    shell
}

fn link(state: LinkState) -> Shell {
    let mut shell = open();
    shell.link = Link::Open(state);
    shell
}

fn with_unnamed() -> Shell {
    let mut shell = open();
    shell.unnamed = vec![
        LocalLine {
            number: 0,
            text: MessageText::new("first".to_owned()),
        },
        LocalLine {
            number: 1,
            text: MessageText::new("second\nline".to_owned()),
        },
    ];
    shell
}

/// The shell with two contacts and a list that could not be read again.
fn with_fault() -> Shell {
    let mut shell = open_with_two();
    shell.contacts.fault = Some(ListFault::Store);
    shell
}

/// Every state the shell draws, with a name for a failed assertion.
pub(super) fn every_state() -> Vec<(String, Shell)> {
    let mut states = vec![
        ("open, empty".to_owned(), open()),
        ("open, two contacts".to_owned(), open_with_two()),
        (
            "open, unreadable".to_owned(),
            open_with(me("Sam Rivera", "sam"), vec![contact(1, "Ada")], 2),
        ),
        (
            "open, not published".to_owned(),
            open_with(unpublished(), Vec::new(), 0),
        ),
        ("open, unnamed".to_owned(), with_unnamed()),
        ("open, list fault".to_owned(), with_fault()),
        ("open, more contacts".to_owned(), with_more()),
        (
            "open, another node answered".to_owned(),
            super::own_node::replaced(open_with_two()),
        ),
    ];
    for &fault in START_FAULTS {
        states.push((format!("failed {fault:?}"), failed(fault)));
    }
    for &state in LINK_STATES {
        states.push((format!("link {state:?}"), link(state)));
    }
    for &fault in LIST_FAULTS {
        let mut shell = open_with_two();
        shell.contacts.fault = Some(fault);
        states.push((format!("list {fault:?}"), shell));
    }
    states.extend(super::chats::every_chat());
    let mut loading = with_more();
    loading.contacts.loading = true;
    states.push(("open, more contacts loading".to_owned(), loading));
    states
}

#[test]
fn while_the_account_opens_the_user_bar_says_so_and_the_home_shows() {
    let run = Run::with(
        Shell::new(),
        ChatScript {
            waits: Waits::Start,
            hold: true,
            ..ChatScript::opened()
        },
        Some(Tier::SystemLogin),
    );
    let html = run.html();
    assert_eq!(run.model().link, Link::Opening);
    assert!(
        html.contains("<p class=\"user-bar-status waiting\" id=\"user-bar-status\"><span class=\"status-dot\" aria-hidden=\"true\"></span><span>Connecting…</span></p>"),
        "{html}"
    );
    assert!(
        html.contains("<p class=\"user-bar-name\"><bdi>Sam Rivera</bdi></p>"),
        "{html}"
    );
    assert!(html.contains(&say(home::QUIET_TITLE)), "{html}");
    assert!(!html.contains("shell-notice"), "{html}");
    // One open, and the pump waits for the first event.
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::OwnPerson,
            ChatCall::KnownNames,
            ChatCall::Contacts(None, 0),
            ChatCall::Chats(None, 0),
            ChatCall::Requests,
            ChatCall::Start,
            ChatCall::NextEvent
        ]
    );
}

#[test]
fn once_open_the_shell_shows_the_own_name_connected_and_no_chat() {
    let run = Run::new();
    let html = run.html();
    assert_eq!(run.model().link, Link::Open(LinkState::Connected));
    assert!(
        html.contains("<p class=\"user-bar-name\"><bdi>Sam Rivera</bdi></p>"),
        "{html}"
    );
    // The own colour, from the own account (`usercolor.py` gives #6e3d70).
    assert!(
        html.contains("<span class=\"avatar avatar-32\" aria-hidden=\"true\" style=\"background-color:#6e3d70;\">S</span>"),
        "{html}"
    );
    assert!(
        html.contains("<p class=\"user-bar-status up\" id=\"user-bar-status\">"),
        "{html}"
    );
    assert!(html.contains("<span>Connected</span>"), "{html}");
    assert!(
        html.contains("<h2 class=\"side-title\">Direct messages</h2>"),
        "{html}"
    );
    assert!(
        html.contains("<p class=\"side-empty\">No chats yet.</p>"),
        "{html}"
    );
    assert!(
        html.contains("<h1 class=\"home-title\">It is quiet in here</h1>"),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<p class=\"home-body\">{}</p>",
            say(home::QUIET_BODY)
        )),
        "{html}"
    );
    assert!(html.contains(">Add a contact</button>"), "{html}");
    assert!(html.contains(">Share my invite</button>"), "{html}");
    assert!(!html.contains(&say(strings::NOT_PUBLISHED.title)), "{html}");
}

#[test]
fn a_user_without_a_display_name_is_shown_by_the_username() {
    let mut who = me("x", "sam");
    who.name = None;
    let run = Run::at(open_with(who, Vec::new(), 0));
    assert!(run.html().contains("<bdi>sam</bdi>"), "{}", run.html());
}

#[test]
fn an_open_that_failed_says_why_and_offers_a_new_try_only_where_it_helps() {
    for &fault in START_FAULTS {
        let run = Run::at(failed(fault));
        let html = run.html();
        let notice = strings::start_fault(fault);
        assert!(html.contains(&say(notice.title)), "{fault:?}: {html}");
        assert!(html.contains(&say(notice.text)), "{fault:?}: {html}");
        assert_eq!(
            html.contains(">Try again</button>"),
            can_retry(fault),
            "{fault:?}: {html}"
        );
        assert!(
            html.contains(&format!(
                "<span>{}</span>",
                say(strings::status(Link::OpenFailed(fault)))
            )),
            "{html}"
        );
        assert!(html.contains("user-bar-status down"), "{html}");
    }
}

#[test]
fn each_state_of_the_link_has_its_words_in_the_user_bar() {
    for state in [
        LinkState::Unreachable,
        LinkState::DeviceRemoved,
        LinkState::Closed,
    ] {
        let html = Run::at(link(state)).html();
        assert!(
            html.contains(&format!("<span>{}</span>", say(strings::link_state(state)))),
            "{html}"
        );
        assert!(html.contains("user-bar-status down"), "{html}");
    }
}

#[test]
fn a_node_that_hands_over_only_a_part_has_the_waiting_tone_and_a_notice_with_no_button() {
    let html = Run::at(link(LinkState::Partly)).html();
    assert!(html.contains("user-bar-status waiting"), "{html}");
    assert!(
        html.contains(&format!(
            "<span>{}</span>",
            say(strings::link_state(LinkState::Partly))
        )),
        "{html}"
    );
    for key in [strings::PARTLY.title, strings::PARTLY.text] {
        assert!(html.contains(&say(key)), "{html}");
    }
    assert!(!html.contains(&say(words::TRY_AGAIN)), "{html}");
    for &state in LINK_STATES {
        let shows = Run::at(link(state))
            .html()
            .contains(&say(strings::PARTLY.title));
        assert_eq!(shows, state == LinkState::Partly, "{state:?}");
    }
}

#[test]
fn contacts_are_rows_of_the_side_column_and_the_home_is_no_longer_quiet() {
    let html = Run::at(open_with_two()).html();
    assert!(
        html.contains("<form id=\"shell-chat-row-0\" class=\"action-form\"><button type=\"submit\" class=\"chat-row\"><span class=\"avatar avatar-40\" aria-hidden=\"true\" style=\"background-color:#2c5389;\">A</span><span class=\"chat-row-name\"><bdi>Ada</bdi></span></button></form>"),
        "{html}"
    );
    // Each row in the colour of its own account.
    assert!(
        html.contains("style=\"background-color:#407e56;\">B</span><span class=\"chat-row-name\"><bdi>Bruno</bdi>"),
        "{html}"
    );
    assert!(html.contains("<form id=\"shell-chat-row-1\""), "{html}");
    assert!(html.contains("<bdi>Bruno</bdi>"), "{html}");
    assert!(!html.contains(&say(side::NO_CHATS)), "{html}");
    assert!(!html.contains(&say(home::QUIET_TITLE)), "{html}");
    // No account in the page: no hex of a key and no data attribute of an account.
    assert!(!html.contains(&"01".repeat(32)), "{html}");
    assert!(!html.contains("data-account"), "{html}");
}

#[test]
fn contacts_this_device_cannot_read_are_counted_with_the_marker_of_their_reset() {
    let html = Run::at(open_with(
        me("Sam Rivera", "sam"),
        vec![contact(1, "Ada")],
        2,
    ))
    .html();
    assert!(
        html.contains("<p class=\"side-unreadable\">2 contacts cannot be read on this device</p>"),
        "{html}"
    );
    assert!(
        marked_parts(&html).contains(&say(strings::UNREADABLE_RESET.what)),
        "{html}"
    );
}

#[test]
fn a_list_that_ends_with_its_rows_offers_no_more_contacts() {
    for shell in [open(), open_with_two()] {
        let html = Run::at(shell).html();
        assert!(!html.contains(&say(side::SHOW_MORE_CONTACTS)), "{html}");
        assert!(!html.contains(&say(side::LOADING_MORE_CONTACTS)), "{html}");
    }
}

#[test]
fn a_list_with_more_contacts_offers_to_show_them() {
    let html = Run::at(with_more()).html();
    assert!(
        html.contains(&format!(">{}</button>", say(side::SHOW_MORE_CONTACTS))),
        "{html}"
    );
    assert!(html.contains("shell-more-contacts"), "{html}");
    assert!(!html.contains(&say(side::LOADING_MORE_CONTACTS)), "{html}");
}

#[test]
fn while_the_next_contacts_are_read_the_link_gives_way_to_a_line_that_says_so() {
    let mut shell = with_more();
    shell.contacts.loading = true;
    let html = Run::at(shell).html();
    assert!(html.contains(&say(side::LOADING_MORE_CONTACTS)), "{html}");
    assert!(!html.contains(&say(side::SHOW_MORE_CONTACTS)), "{html}");
}

#[test]
fn a_page_that_could_not_be_read_says_so_beside_the_link_that_tries_again() {
    let mut shell = with_more();
    shell.contacts.fault = Some(ListFault::Store);
    let html = Run::at(shell.clone()).html();
    assert!(html.contains(&say(side::CONTACTS_FAULT)), "{html}");
    assert!(html.contains(&say(side::SHOW_MORE_CONTACTS)), "{html}");
    assert!(html.contains("<bdi>Bruno</bdi>"), "{html}");
    // The next read runs: the fault stays until a read answers.
    shell.contacts.loading = true;
    let html = Run::at(shell).html();
    assert!(html.contains(&say(side::CONTACTS_FAULT)), "{html}");
    assert!(html.contains(&say(side::LOADING_MORE_CONTACTS)), "{html}");
}

#[test]
fn a_list_that_could_not_be_read_again_says_so_and_keeps_its_rows() {
    let html = Run::at(with_fault()).html();
    assert!(html.contains(&say(side::CONTACTS_FAULT)), "{html}");
    assert!(html.contains("<bdi>Ada</bdi>"), "{html}");
}

#[test]
fn a_username_that_is_not_published_has_its_note() {
    let html = Run::at(open_with(unpublished(), Vec::new(), 0)).html();
    assert!(html.contains(&say(strings::NOT_PUBLISHED.title)), "{html}");
    assert!(html.contains(&say(strings::NOT_PUBLISHED.text)), "{html}");
    assert!(html.contains(">Publish my username</button>"), "{html}");
}

#[test]
fn messages_from_unnamed_senders_are_shown_as_text_with_their_notice() {
    let html = Run::at(with_unnamed()).html();
    assert!(html.contains(&say(strings::UNNAMED.title)), "{html}");
    assert!(
        html.contains("<div class=\"message-body\"><p dir=\"auto\">first</p></div><div class=\"message-body\"><p dir=\"auto\">second</p><p dir=\"auto\">line</p></div>"),
        "{html}"
    );
}

#[test]
fn the_shell_has_the_banner_that_its_protection_asks_for() {
    let table = [
        (Some(Tier::Hardware), None),
        (Some(Tier::SystemLogin), None),
        (Some(Tier::PasswordOnly), Some(PASSWORD_ONLY_BANNER)),
        (Some(Tier::Unrecognised), Some(UNKNOWN_PROTECTION_BANNER)),
        (None, Some(UNKNOWN_PROTECTION_BANNER)),
    ];
    for (tier, banner) in table {
        let html = Run::with(open(), held(), tier).html();
        for notice in [PASSWORD_ONLY_BANNER, UNKNOWN_PROTECTION_BANNER] {
            assert_eq!(
                html.contains(&say(notice.title)),
                banner == Some(notice),
                "{tier:?}: {html}"
            );
        }
    }
}

#[test]
fn every_marker_of_a_state_names_its_part() {
    for (name, shell) in every_state() {
        let html = Run::at(shell.clone()).html();
        // "Share my invite" opens the add flow with the own card: no marker.
        let mut expected = BTreeSet::new();
        if shell.contacts.unreadable > 0 {
            expected.insert(say(strings::UNREADABLE_RESET.what));
        }
        assert_eq!(marked_parts(&html), expected, "{name}");
    }
}

#[test]
fn no_state_takes_anything_from_outside_the_app() {
    for (name, shell) in every_state() {
        let html = Run::at(shell).html();
        assert_takes_nothing_from_outside(&html);
        assert_only_user_colours(&html);
        assert!(
            html.contains("Development build, test accounts only"),
            "{name}"
        );
    }
}

#[test]
fn every_class_the_shell_draws_has_a_rule_in_the_style_sheet() {
    let sheet = sheet();
    for (name, shell) in every_state() {
        for class in classes_of(&Run::at(shell).html()) {
            assert!(has_rule_for(&sheet, &class), "{name}: no rule for .{class}");
        }
    }
}

/// The icon of a button, as it opens before its label.
fn icon_then(name: IconName, label: &str) -> String {
    format!(
        "<svg class=\"icon icon-17\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{}\"></path></svg>{label}</button>",
        name.path()
    )
}

#[test]
fn the_buttons_of_the_home_carry_the_icons_of_the_design() {
    let html = Run::at(open_with(unpublished(), Vec::new(), 0)).html();
    assert!(
        html.contains(&icon_then(IconName::Plus, &say(home::ADD_CONTACT))),
        "{html}"
    );
    assert!(
        html.contains(&icon_then(IconName::Link, &say(home::SHARE_INVITE))),
        "{html}"
    );
    assert!(
        html.contains(&icon_then(IconName::Globe, &say(home::PUBLISH_USERNAME))),
        "{html}"
    );
    // "Publish my username" is the small neutral button of the design.
    let at = html.find(&say(home::PUBLISH_USERNAME)).expect("the button");
    let start = html[..at].rfind("<button").expect("its tag");
    assert!(
        html[start..at].contains("class=\"button neutral small\""),
        "{html}"
    );
}
