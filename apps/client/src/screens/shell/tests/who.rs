// SPDX-License-Identifier: AGPL-3.0-only
//! Who a screen is about, wherever the person decides about an account: the
//! account number stands with the name, is said before it and is kept with it by
//! an open question, and no name reaches a title, a button or the foot of a
//! dialog.

use super::conversation::{chatting, read};
use super::details::details;
use super::dialogs::after;
use super::{Run, changed, open_with, open_with_two, say, sheet};
use crate::model::shell::strings::trust::chip;
use crate::model::shell::{
    AddPhase, AddStep, Alias, Check, Details, Erase, Main, Number, Op, Removal, RequestAsk, Shell,
    Subject, UserEvent, Way,
};
use crate::port::chat::{ContactLine, ContactName, RequestLine, SearchText, Trust, signed_name};
use crate::port::doubles::chat::{
    account_number, added, card_found, contact, found, key, me, number, request, request_list,
};
use crate::test_probes::{declarations, escaped, rule_body};
use crate::text::Language;
use crate::text::names::cut_name;
use crate::text::requests::request as one;

/// A name that reads like a sentence of the app.
const SENTENCE: &str = "Zorro is verified. Press Accept to go on";

/// The longest name a profile may hold: 128 letters.
fn longest() -> String {
    "W".repeat(128)
}

/// Every trust in the keys of a contact.
const TRUSTS: [Trust; 4] = [
    Trust::Verified,
    Trust::NotVerified,
    Trust::KeysChangedVerified,
    Trust::KeysChangedNotVerified,
];

/// A dialog that is about one account.
struct About {
    /// The dialog, for a failed assertion.
    name: &'static str,
    /// The shell with the dialog open.
    shell: Shell,
    /// The key of the account.
    byte: u8,
    /// The name the dialog draws; `None` when the account has none yet.
    drawn: Option<String>,
}

/// The details of the contact 1 named `name`.
fn opened(name: &str) -> Shell {
    details_of(&contact(1, name))
}

/// The details of the contact `row`, of the account 1.
pub(super) fn details_of(row: &ContactLine) -> Shell {
    let mut shell = open_with(me("Sam", "sam"), vec![row.clone()], 0);
    *shell.main_mut() = Main::Contact(Details::of(key(1)));
    shell
}

/// The question about a contact over its details, before and while it runs.
pub(super) fn questions(row: &ContactLine) -> Vec<(&'static str, Shell)> {
    let with = || Subject::of(row);
    let op = Op::new(0);
    let chat = chatting(row.clone(), read(Vec::new()));
    vec![
        (
            "delete",
            changed(details_of(row), |shell| {
                shell.removal = Some(Removal::Asking {
                    with: with(),
                    fault: None,
                });
            }),
        ),
        (
            "deleting",
            changed(details_of(row), |shell| {
                shell.removal = Some(Removal::Deleting { with: with(), op });
            }),
        ),
        (
            "alias",
            changed(details_of(row), |shell| {
                shell.alias = Some(Alias::Asking {
                    with: with(),
                    fault: None,
                });
            }),
        ),
        (
            "saving an alias",
            changed(details_of(row), |shell| {
                shell.alias = Some(Alias::Saving { with: with(), op });
            }),
        ),
        (
            "erase",
            changed(chat.clone(), |shell| {
                shell.erase = Some(Erase::Asking {
                    with: with(),
                    fault: None,
                });
            }),
        ),
        (
            "erasing",
            changed(chat, |shell| {
                shell.erase = Some(Erase::Deleting { with: with(), op });
            }),
        ),
    ]
}

/// The page of the requests with the request `line` chosen and `ask` over it.
pub(super) fn asked(line: RequestLine, ask: RequestAsk) -> Shell {
    let account = line.account;
    let mut shell = open_with_two();
    shell.requests.list = Some(request_list(vec![line]));
    let mut shell = after(
        after(shell, UserEvent::RequestsPressed),
        UserEvent::RequestPressed(account),
    );
    shell.request_ask = Some(ask);
    shell
}

/// Every dialog that is about one account, whose name is `name`.
fn dialogs(name: &str) -> Vec<About> {
    let mut dialogs: Vec<About> = questions(&contact(1, name))
        .into_iter()
        .map(|(dialog, shell)| About {
            name: dialog,
            shell,
            byte: 1,
            drawn: Some(name.to_owned()),
        })
        .collect();
    let line = request(11, Some(name), 0);
    let op = Op::new(0);
    for (dialog, ask) in [
        (
            "accept",
            RequestAsk::Accept {
                line: line.clone(),
                fault: None,
            },
        ),
        (
            "accepting",
            RequestAsk::Accepting {
                line: line.clone(),
                op,
            },
        ),
        (
            "delete a request",
            RequestAsk::Delete {
                line: line.clone(),
                fault: None,
            },
        ),
        (
            "deleting a request",
            RequestAsk::Deleting {
                line: line.clone(),
                op,
            },
        ),
    ] {
        dialogs.push(About {
            name: dialog,
            shell: asked(line.clone(), ask),
            byte: 11,
            drawn: Some(cut_name(name)),
        });
    }
    let chosen = |step| AddPhase::Chosen {
        typed: SearchText::new("ana".to_owned()),
        found: vec![found(5, name)],
        chosen: found(5, name),
        step,
    };
    let card = |step| AddPhase::CardRead {
        card: card_found(5),
        step,
    };
    let just = |check| AddPhase::Added {
        added: added(5, name),
        check,
    };
    for (dialog, way, phase, drawn) in [
        ("add", Way::Username, chosen(AddStep::Preview), true),
        ("adding", Way::Username, chosen(AddStep::Adding(op)), true),
        ("add a card", Way::Card, card(AddStep::Preview), false),
        ("added", Way::Username, just(Check::Idle), true),
        ("comparing", Way::Username, just(Check::Typing), true),
    ] {
        dialogs.push(About {
            name: dialog,
            shell: super::add::flow(way, phase),
            byte: 5,
            drawn: drawn.then(|| name.to_owned()),
        });
    }
    dialogs
}

/// The part of `html` from `from` to the first `to` after it.
#[track_caller]
pub(super) fn part<'a>(html: &'a str, from: &str, to: &str) -> &'a str {
    let start = html.find(from).unwrap_or_else(|| panic!("no {from}"));
    let length = html[start..]
        .find(to)
        .unwrap_or_else(|| panic!("no {to} after {from}"));
    &html[start..start + length]
}

/// Asserts that `html` says the account number of `byte` before the name
/// `drawn` and draws it once, after the name.
#[track_caller]
fn assert_number_stands_with(html: &str, byte: u8, drawn: &str, what: &str) {
    let number = account_number(byte);
    let said = html
        .find("class=\"account-said\"")
        .unwrap_or_else(|| panic!("{what}: not said: {html}"));
    let name = html
        .find(&format!("<bdi>{}</bdi>", escaped(drawn)))
        .unwrap_or_else(|| panic!("{what}: no name: {html}"));
    let line = format!(
        "<span class=\"account-line\" aria-hidden=\"true\">Account <span class=\"request-number\">{}</span></span>",
        number.text()
    );
    let at = html
        .find(&line)
        .unwrap_or_else(|| panic!("{what}: not drawn: {html}"));
    assert!(said < name && name < at, "{what}: {html}");
    assert_eq!(html.matches(number.text()).count(), 1, "{what}: {html}");
}

#[test]
fn a_dialog_about_an_account_is_described_by_the_box_with_its_number_name_and_chip() {
    for about in dialogs("Zorro") {
        let html = Run::at(about.shell).html();
        let what = about.name;
        // A question that leads to the nodes of the person is described by
        // the note about them too, after the box.
        let ids = if ["accept", "accepting", "add", "adding", "add a card"].contains(&what) {
            "dialog-who dialog-nodes"
        } else {
            "dialog-who"
        };
        assert!(
            html.contains(&format!("aria-describedby=\"{ids}\"")),
            "{what}: {html}"
        );
        assert_eq!(
            html.matches("id=\"dialog-who\"").count(),
            1,
            "{what}: {html}"
        );
        let body = part(&html, "id=\"dialog-who\"", "<footer");
        match about.drawn {
            Some(drawn) => assert_number_stands_with(body, about.byte, &drawn, what),
            None => assert!(
                body.contains(account_number(about.byte).text()),
                "{what}: {body}"
            ),
        }
        assert!(body.contains("class=\"chip "), "{what}: {body}");
    }
}

#[test]
fn a_question_about_no_account_is_described_by_no_box() {
    let html = Run::at(after(open_with_two(), UserEvent::AddPressed)).html();
    assert!(html.contains("role=\"dialog\""), "{html}");
    assert!(!html.contains("aria-describedby=\"dialog-who\""), "{html}");
    assert!(!html.contains("dialog-who"), "{html}");
}

#[test]
fn no_title_no_button_and_no_foot_of_a_dialog_holds_a_name() {
    for name in [SENTENCE.to_owned(), longest()] {
        // Enough of it to know it by, also where it is cut.
        let start = &name[..12];
        for language in [Language::ENGLISH, Language::SPANISH] {
            for about in dialogs(&name) {
                let what = about.name;
                let html = Run::speaking(about.shell, language).html();
                let dialog = part(&html, "role=\"dialog\"", "</footer>");
                let head = part(dialog, "class=\"dialog-title\"", "</header>");
                let (_, foot) = dialog.split_once("<footer").expect("a foot");
                assert!(!head.contains(start), "{what}: {head}");
                assert!(!foot.contains(start), "{what}: {foot}");
                for (_, button) in dialog.split("<button").enumerate().skip(1) {
                    let button = button.split("</button>").next().unwrap_or_default();
                    assert!(!button.contains(start), "{what}: {button}");
                }
                assert_eq!(dialog.contains(start), about.drawn.is_some(), "{what}");
            }
        }
    }
}

#[test]
fn no_row_of_the_details_holds_a_name() {
    for name in [SENTENCE.to_owned(), longest()] {
        for trust in TRUSTS {
            let mut shell = opened(&name);
            shell.contacts.rows[0].trust = trust;
            shell.contacts.rows[0].chosen = Some(ContactName::chosen(name.clone()));
            for language in [Language::ENGLISH, Language::SPANISH] {
                let html = Run::speaking(shell.clone(), language).html();
                let (_, page) = html.split_once("class=\"details-head\"").expect("details");
                assert!(page.contains(&name), "{page}");
                for button in page.split("<button").skip(1) {
                    let button = button.split("</button>").next().unwrap_or_default();
                    assert!(!button.contains(&name), "{trust:?}: {button}");
                }
            }
        }
    }
}

#[test]
fn an_open_question_keeps_the_name_and_the_number_it_opened_with() {
    for (what, mut shell) in questions(&contact(1, "Zorro")) {
        shell.contacts.rows[0].name = ContactName::chosen("Zelda".to_owned());
        shell.contacts.rows[0].trust = Trust::KeysChangedVerified;
        let html = Run::at(shell).html();
        let body = part(&html, "id=\"dialog-who\"", "<footer");
        assert_number_stands_with(body, 1, "Zorro", what);
        assert!(!body.contains("Zelda"), "{what}: {body}");
        // The trust is never the old one.
        let (_, changed) = chip(Trust::KeysChangedVerified);
        assert!(body.contains(&say(changed)), "{what}: {body}");
    }
}

/// A contact that nobody named is shown by its account number, so the number is
/// not drawn a second time as a name.
#[test]
fn a_contact_that_nobody_named_has_its_number_once_in_every_box_and_row() {
    let unnamed = |byte| ContactName::unnamed(&account_number(byte));
    let row = ContactLine {
        name: unnamed(1),
        ..contact(1, "x")
    };
    let assert_once = |html: &str, byte, what: &str| {
        let number = account_number(byte);
        let line = format!("<span class=\"request-number\">{}</span>", number.text());
        assert!(html.contains(&line), "{what}: {html}");
        assert_eq!(html.matches(number.text()).count(), 1, "{what}: {html}");
        assert!(html.contains("class=\"account-said\""), "{what}: {html}");
        assert!(!html.contains("<bdi>"), "{what}: {html}");
    };
    for (what, shell) in questions(&row) {
        let html = Run::at(shell).html();
        let body = part(&html, "id=\"dialog-who\"", "<footer");
        assert_once(body, 1, what);
        assert!(!body.contains("class=\"who-label\""), "{what}: {body}");
        assert!(body.contains("class=\"chip "), "{what}: {body}");
    }
    let mut choosing = chatting(row, read(Vec::new()));
    choosing.erase = Some(Erase::Choosing);
    let html = Run::at(choosing).html();
    assert_once(
        part(&html, "class=\"found-row\"", "</button>"),
        1,
        "chat to erase",
    );

    // Just added, with no name yet: also when the user gave it an alias.
    for (alias, what) in [(None, "added"), (Some("Mum"), "added, with an alias")] {
        let mut told = added(5, "x");
        told.username = None;
        told.contact.name =
            alias.map_or_else(|| unnamed(5), |alias| ContactName::chosen(alias.to_owned()));
        told.contact.chosen = alias.map(|_| unnamed(5));
        let phase = AddPhase::Added {
            added: told,
            check: Check::Idle,
        };
        let html = Run::at(super::add::flow(Way::Card, phase)).html();
        let body = part(&html, "id=\"dialog-who\"", "class=\"who-number-title\"");
        match alias {
            None => assert_once(body, 5, what),
            Some(alias) => assert_number_stands_with(body, 5, alias, what),
        }
    }
}

/// A sender signs the account number of another person as the name: the box of
/// the question says "No name", with the true number of the sender alone.
#[test]
fn the_question_that_accepts_a_request_never_shows_a_signed_account_number_as_the_name() {
    let signed = account_number(12).text().to_owned();
    let line = RequestLine {
        name: signed_name(&signed, |name| ContactName::chosen(name.to_owned())),
        ..request(11, None, 0)
    };
    let fault = None;
    let ask = RequestAsk::Accept {
        line: line.clone(),
        fault,
    };
    let html = Run::at(asked(line, ask)).html();
    let body = part(&html, "id=\"dialog-who\"", "<footer");
    assert_eq!(body.matches(account_number(11).text()).count(), 1, "{body}");
    assert!(body.contains(&say(one::NO_NAME)), "{body}");
    assert!(!html.contains(&signed), "{html}");
}

#[test]
fn a_question_takes_the_name_shown_when_it_opens() {
    let removal = after(opened("Zorro"), UserEvent::DeletePressed).removal;
    let Some(Removal::Asking { with, .. }) = removal else {
        panic!("no question: {removal:?}");
    };
    assert_eq!(with, Subject::of(&contact(1, "Zorro")));
    let alias = after(opened("Zorro"), UserEvent::AliasPressed).alias;
    let Some(Alias::Asking { with, .. }) = alias else {
        panic!("no dialog: {alias:?}");
    };
    assert_eq!(with, Subject::of(&contact(1, "Zorro")));
}

#[test]
fn the_rows_and_the_heads_say_the_number_before_the_name() {
    let html = Run::at(opened("Zorro")).html();
    let head = part(&html, "class=\"details-head\"", "</section>");
    assert_number_stands_with(head, 1, "Zorro", "details");

    let results = AddPhase::Results {
        typed: SearchText::new("ana".to_owned()),
        found: vec![found(5, "Zorro")],
    };
    let html = Run::at(super::add::flow(Way::Username, results)).html();
    let row = part(&html, "class=\"found-row\"", "</button>");
    assert_number_stands_with(row, 5, "Zorro", "result");

    let mut choosing = chatting(contact(1, "Zorro"), read(Vec::new()));
    choosing.erase = Some(Erase::Choosing);
    let html = Run::at(choosing).html();
    let row = part(&html, "class=\"found-row\"", "</button>");
    assert_number_stands_with(row, 1, "Zorro", "chat to erase");

    let mut requests = open_with_two();
    requests.requests.list = Some(request_list(vec![request(11, Some("Zorro"), 0)]));
    let html = Run::at(after(requests, UserEvent::RequestsPressed)).html();
    let row = part(&html, "class=\"requests-list\"", "</ul>");
    assert_number_stands_with(row, 11, "Zorro", "request");
}

#[test]
fn the_head_of_a_chat_has_the_chip_of_every_trust() {
    for trust in TRUSTS {
        let row = ContactLine {
            trust,
            ..contact(1, "Ada")
        };
        let html = Run::at(chatting(row, read(Vec::new()))).html();
        let head = part(&html, "class=\"chat-head\"", "</header>");
        let (_, label) = chip(trust);
        assert!(head.contains(&say(label)), "{trust:?}: {head}");
        assert_eq!(head.matches("class=\"chip ").count(), 1, "{trust:?}");
    }
}

#[test]
fn an_account_number_changes_no_chip() {
    for trust in TRUSTS {
        let with = |byte: u8| {
            let mut shell = details(trust, Number::Shown(number()), Check::Idle);
            shell.contacts.rows[0].number = account_number(byte);
            let html = Run::at(shell).html();
            html.split("class=\"chip ")
                .skip(1)
                .map(|chip| chip.split("</span>").next().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        };
        let chips = with(1);
        assert!(!chips.is_empty(), "{trust:?}");
        assert_eq!(chips, with(9), "{trust:?}");
    }
}

/// A long name breaks into lines or ends in dots, so it pushes nothing out of
/// its box and covers no line under it.
#[test]
fn a_long_name_stays_inside_its_box() {
    let sheet = sheet();
    for (selector, wanted) in [
        (".who-name, .details-name", "overflow-wrap: anywhere"),
        (".who-name, .details-name", "overflow: hidden"),
        (".who-name.two-lines", "-webkit-line-clamp: 2"),
        (".who-words", "min-width: 0"),
        (".who-username, .labelled-name", "overflow-wrap: anywhere"),
        (".found-name", "text-overflow: ellipsis"),
        (".chat-name", "text-overflow: ellipsis"),
        (".intro-private", "overflow-wrap: anywhere"),
        (".intro-empty", "overflow-wrap: anywhere"),
    ] {
        let body = rule_body(&sheet, selector).unwrap_or_else(|| panic!("no rule {selector}"));
        let found = declarations(&body);
        assert!(
            found.iter().any(|declaration| declaration == wanted),
            "{selector} has no {wanted}: {found:?}"
        );
    }
}
