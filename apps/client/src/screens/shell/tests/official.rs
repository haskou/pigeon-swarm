// SPDX-License-Identifier: AGPL-3.0-only
//! Where "Not official" stands on the pages of the shell, in both languages, and
//! where it does not.

use super::add::flow;
use super::conversation::{chatting, read};
use super::dialogs::after;
use super::who::{asked, details_of, part, questions};
use super::{Run, open_with, sheet};
use crate::model::shell::{
    AddFlow, AddPhase, AddStep, Check, Erase, Number, RequestAsk, Shell, UserEvent, Way,
};
use crate::port::chat::{
    AddFault, Added, ContactLine, ContactName, Direction, Found, RequestLine, RequestTrust,
    SearchText, Trust,
};
use crate::port::doubles::chat::{
    account_number, added, contact, found, key, line, me, request, request_list,
};
use crate::test_probes::{declarations, rule_body};
use crate::text::Language;

/// The words of the chip.
const WORDS: [(Language, &str); 2] = [
    (Language::ENGLISH, "Not official"),
    (Language::SPANISH, "No oficial"),
];

/// Every trust that does not take the chip away.
const NOT_VERIFIED: [Trust; 3] = [
    Trust::NotVerified,
    Trust::KeysChangedVerified,
    Trust::KeysChangedNotVerified,
];

/// The name `name` of another account; `imitates` is the answer of the backend.
fn theirs(name: &str, imitates: bool) -> ContactName {
    ContactName::of_another(name.to_owned(), imitates)
}

/// The contact 1, "Support", with `trust`.
fn support(trust: Trust, imitates: bool) -> ContactLine {
    ContactLine {
        name: theirs("Support", imitates),
        trust,
        ..contact(1, "Support")
    }
}

/// The contact 1 with the alias "Support" of the user over the name `chosen`.
fn aliased(trust: Trust, chosen: ContactName) -> ContactLine {
    ContactLine {
        chosen: Some(chosen),
        ..support(trust, false)
    }
}

/// The request 11 of "Support".
fn asking(trust: RequestTrust, imitates: bool) -> RequestLine {
    RequestLine {
        name: Some(theirs("Support", imitates)),
        trust,
        ..request(11, None, 0)
    }
}

/// The page of the requests with `line`, which is open when `open`.
fn requests(line: RequestLine, open: bool) -> Shell {
    let account = line.account;
    let mut shell = open_with(me("Sam", "sam"), Vec::new(), 0);
    shell.requests.list = Some(request_list(vec![line]));
    let page = after(shell, UserEvent::RequestsPressed);
    if open {
        after(page, UserEvent::RequestPressed(account))
    } else {
        page
    }
}

/// The account 5 that a search found.
fn result(imitates: bool) -> Found {
    Found {
        username: theirs("support", imitates),
        ..found(5, "support")
    }
}

/// The search with its one result, which is chosen when `chosen`.
fn search(imitates: bool, chosen: bool) -> Shell {
    if chosen {
        return question(imitates, AddStep::Preview, false);
    }
    let typed = SearchText::new("support".to_owned());
    let found = vec![result(imitates)];
    flow(Way::Username, AddPhase::Results { typed, found })
}

/// The question about the result in `step`; `compared` when its number matched
/// after an add was refused.
fn question(imitates: bool, step: AddStep, compared: bool) -> Shell {
    let phase = AddPhase::Chosen {
        typed: SearchText::new("support".to_owned()),
        found: vec![result(imitates)],
        chosen: result(imitates),
        step,
    };
    let mut shell = flow(Way::Username, phase);
    shell.add = shell.add.map(|flow| AddFlow { compared, ..flow });
    shell
}

/// The card of a contact just added.
fn just_added(contact: ContactLine, username: Option<ContactName>) -> Shell {
    let added = Added {
        contact,
        username,
        ..added(1, "Support")
    };
    let check = Check::Idle;
    flow(Way::Username, AddPhase::Added { added, check })
}

/// How often the chip stands in `html`, in the words of `label`.
fn chips(html: &str, label: &str) -> usize {
    let chips = html.split("<span class=\"chip warn\">").skip(1);
    chips
        .filter(|chip| {
            chip.split("</span>")
                .next()
                .unwrap_or_default()
                .ends_with(label)
        })
        .count()
}

/// Every page and question about a contact with `row`, the part of the page that
/// is about it, and where that part ends.
fn of_a_contact(row: &ContactLine) -> Vec<(String, Shell, &'static str, &'static str)> {
    let chat = || chatting(row.clone(), read(Vec::new()));
    let mut places = vec![
        ("list".to_owned(), chat(), "class=\"side-list\"", "</aside>"),
        (
            "head".to_owned(),
            chat(),
            "class=\"chat-head\"",
            "</header>",
        ),
        (
            "details".to_owned(),
            details_of(row),
            "class=\"details\"",
            "</section>",
        ),
        (
            "history to delete".to_owned(),
            Shell {
                erase: Some(Erase::Choosing),
                ..chat()
            },
            "class=\"found-row\"",
            "</button>",
        ),
    ];
    let boxed =
        |(what, shell): (&str, Shell)| (what.to_owned(), shell, "id=\"dialog-who\"", "<footer");
    places.extend(questions(row).into_iter().map(boxed));
    places.push(boxed(("just added", just_added(row.clone(), None))));
    places
}

/// Every page and question about a request with `line`, as [`of_a_contact`].
fn of_a_request(line: &RequestLine) -> Vec<(String, Shell, &'static str, &'static str)> {
    let ask = |ask| asked(line.clone(), ask);
    let accept = RequestAsk::Accept {
        line: line.clone(),
        fault: None,
    };
    let delete = RequestAsk::Delete {
        line: line.clone(),
        fault: None,
    };
    let (row, panel) = ("class=\"request-item\"", "class=\"request-panel\"");
    let who = "id=\"dialog-who\"";
    vec![
        (
            "requests".to_owned(),
            requests(line.clone(), false),
            row,
            "</li>",
        ),
        (
            "a request".to_owned(),
            requests(line.clone(), true),
            panel,
            "</section>",
        ),
        ("accept".to_owned(), ask(accept), who, "<footer"),
        ("delete a request".to_owned(), ask(delete), who, "<footer"),
    ]
}

/// Asserts that the part of each page of `places` has the chip `count` times, in
/// both languages.
#[track_caller]
fn assert_chips(places: Vec<(String, Shell, &'static str, &'static str)>, count: usize) {
    for (what, shell, from, to) in places {
        for (language, label) in WORDS {
            let html = Run::speaking(shell.clone(), language).html();
            let place = part(&html, from, to);
            assert_eq!(chips(place, label), count, "{what}, {label}: {place}");
        }
    }
}

#[test]
fn a_contact_with_a_reserved_name_has_the_chip_in_every_place_until_it_is_verified() {
    for trust in NOT_VERIFIED {
        assert_chips(of_a_contact(&support(trust, true)), 1);
    }
    assert_chips(of_a_contact(&support(Trust::Verified, true)), 0);
    assert_chips(of_a_contact(&support(Trust::NotVerified, false)), 0);
}

#[test]
fn a_request_with_a_reserved_name_has_the_chip_in_every_place_until_it_is_compared() {
    for trust in [RequestTrust::NotCompared, RequestTrust::KeysChanged] {
        assert_chips(of_a_request(&asking(trust, true)), 1);
    }
    assert_chips(of_a_request(&asking(RequestTrust::Compared, true)), 0);
    assert_chips(of_a_request(&asking(RequestTrust::NotCompared, false)), 0);
}

#[test]
fn the_head_alone_has_the_chip_over_the_messages_and_over_an_empty_chat() {
    let received = |place| line(place, Direction::Received, "Write back today", 1_000);
    for lines in [vec![received(1), received(2)], Vec::new()] {
        let row = support(Trust::NotVerified, true);
        let name = if lines.is_empty() {
            "intro"
        } else {
            "Write back today"
        };
        let shell = chatting(row, read(lines));
        for (language, label) in WORDS {
            let html = Run::speaking(shell.clone(), language).html();
            let chat = part(&html, "class=\"conversation\"", "</section>");
            let (head, stream) = chat.split_once("</header>").expect("a head");
            assert_eq!(chips(head, label), 1, "{head}");
            // The part under the head draws the name, and no chip.
            assert!(
                stream.contains(name) && stream.contains("Support"),
                "{stream}"
            );
            assert_eq!(stream.matches(label).count(), 0, "{stream}");
        }
    }
}

#[test]
fn a_search_result_has_the_chip_beside_not_verified_and_so_has_its_question() {
    for (imitates, count) in [(true, 1), (false, 0)] {
        let places = vec![
            (
                "result".to_owned(),
                search(imitates, false),
                "class=\"found-row\"",
                "</button>",
            ),
            (
                "add".to_owned(),
                search(imitates, true),
                "id=\"dialog-who\"",
                "<footer",
            ),
        ];
        for (_, shell, from, to) in &places {
            let html = Run::at(shell.clone()).html();
            assert_eq!(chips(part(&html, from, to), "Not verified"), 1, "{html}");
        }
        assert_chips(places, count);
    }
}

#[test]
fn an_add_refused_for_changed_keys_keeps_the_chip_until_its_number_matched() {
    let comparing = AddStep::Comparing {
        number: Number::Hidden,
        check: Check::Typing,
    };
    for (step, compared, count) in [
        (AddStep::Refused(AddFault::KeysChanged), false, 1),
        (AddStep::Refused(AddFault::KeysToCompare), false, 1),
        (comparing, false, 1),
        (AddStep::Preview, true, 0),
        (AddStep::Refused(AddFault::Unreachable), true, 0),
    ] {
        for (imitates, count) in [(true, count), (false, 0)] {
            let shell = question(imitates, step.clone(), compared);
            let what = format!("{step:?}");
            assert_chips(vec![(what, shell, "id=\"dialog-who\"", "<footer")], count);
        }
    }
}

#[test]
fn a_row_with_a_message_that_was_not_sent_keeps_the_chip() {
    let row = support(Trust::NotVerified, true);
    let mut shell = open_with(me("Sam", "sam"), vec![row.clone()], 0);
    shell.chats.unsent = vec![row];
    let html = Run::at(shell.clone()).html();
    let list = part(&html, "class=\"side-list\"", "</aside>");
    assert_eq!(list.matches(">Not sent<").count(), 1, "{list}");
    assert_chips(
        vec![("list".to_owned(), shell, "class=\"side-list\"", "</aside>")],
        1,
    );
}

#[test]
fn an_alias_has_no_chip_and_the_name_under_it_has_one() {
    let alias = aliased(Trust::NotVerified, theirs("Ada", false));
    assert_chips(of_a_contact(&alias), 0);

    // The account chose the name: only the pages that draw that name mark it.
    let row = aliased(Trust::NotVerified, theirs("Support", true));
    for (what, shell, from, to) in of_a_contact(&row) {
        let html = Run::at(shell).html();
        let place = part(&html, from, to);
        let count = usize::from(matches!(what.as_str(), "details" | "just added"));
        assert_eq!(chips(place, "Not official"), count, "{what}: {place}");
    }
    let html = Run::at(details_of(&row)).html();
    let page = part(&html, "class=\"details\"", "</section>");
    let line = page
        .find("class=\"labelled-name\"")
        .expect("the chosen name");
    assert!(
        line < page.find("Not official").expect("the chip"),
        "{page}"
    );
}

#[test]
fn the_username_an_account_was_found_by_marks_the_contact_just_added() {
    let ada = |trust| ContactLine {
        name: theirs("Ada", false),
        trust,
        ..contact(1, "Ada")
    };
    for (trust, count) in [(Trust::NotVerified, 1), (Trust::Verified, 0)] {
        let shell = just_added(ada(trust), Some(theirs("support", true)));
        let place = ("found".to_owned(), shell, "id=\"dialog-who\"", "<footer");
        assert_chips(vec![place], count);
    }
}

#[test]
fn the_chip_is_there_before_the_names_of_the_contacts_are_read() {
    let unread = |mut shell: Shell| {
        shell.names = crate::model::shell::Names::unread();
        shell
    };
    let mut places = of_a_contact(&support(Trust::NotVerified, true));
    places.extend(of_a_request(&asking(RequestTrust::NotCompared, true)));
    places.push((
        "result".to_owned(),
        search(true, false),
        "class=\"found-row\"",
        "</button>",
    ));
    let places = places
        .into_iter()
        .map(|(what, shell, from, to)| (what, unread(shell), from, to))
        .collect();
    assert_chips(places, 1);
}

#[test]
fn the_chip_stands_under_the_number_and_the_number_is_whole() {
    let html = Run::at(requests(asking(RequestTrust::NotCompared, true), false)).html();
    let row = part(&html, "class=\"request-item\"", "</li>");
    let number = row.find(account_number(11).text()).expect("the number");
    assert!(
        number < row.find("Not official").expect("the chip"),
        "{row}"
    );

    // Two contacts of one name: the start of the number, then the chip.
    let rows = vec![
        support(Trust::NotVerified, true),
        ContactLine {
            account: key(40),
            ..support(Trust::Verified, true)
        },
    ];
    let html = Run::at(open_with(me("Sam", "sam"), rows, 0)).html();
    let list = part(&html, "class=\"side-list\"", "</aside>");
    assert_eq!(chips(list, "Not official"), 1, "{list}");
    let mark = list.find("class=\"account-line\"").expect("the mark");
    assert!(
        mark < list.find("Not official").expect("the chip"),
        "{list}"
    );
}

#[test]
fn the_chip_has_a_line_of_its_own_and_the_words_of_a_head_are_never_cut() {
    let css = sheet();
    let of = |rule: &str| declarations(&rule_body(&css, rule).expect("the rule"));
    let has = |rule: &str, line: &str| of(rule).contains(&line.to_owned());
    assert!(has(".name-sign", "display: flex"));
    assert!(has(".found-chips", "flex-direction: column"));
    assert!(has(".found-chips", "flex: none"));
    assert!(has(".chat-head > .chip", "flex: none"));
}
