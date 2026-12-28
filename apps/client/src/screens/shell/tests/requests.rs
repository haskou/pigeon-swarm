// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests in a page: the entry, the list, the panel, the four
//! questions, and the words about the sender in each state.

use pigeon_platform::utc_offset::UtcOffset;

use super::stream::region;
use super::variants::{ACCEPT_FAULTS, LIST_FAULTS, NUMBER_FAULTS, REQUEST_DELETE_FAULTS};
use super::{
    NOW_MS, Run, changed, held, notice_said, open_with_two, said_clock, said_day, say, sheet,
};
use crate::model::shell::requests::First;
use crate::model::shell::strings::UNNAMED;
use crate::model::shell::strings::{history, requests as strings};
use crate::model::shell::{
    AddPhase, AddStep, Check, Full, LocalLine, Main, Number, Op, Outcome, PortAnswer, RequestAsk,
    Said, Setting, Shell, ShellEvent, Strangers, Texts, UserEvent, Way,
};
use crate::port::chat::{
    AcceptFault, Accepted, ChatEvent, ContactLine, ContactPage, ListFault, MessageText,
    NumberFault, RequestDeleteFault, RequestLine, RequestList, RequestSet, RequestTexts,
    RequestTrust, RequestsDeleted, StrangersFault, TextsFault, Trust, TypedNumber,
};
use crate::port::doubles::chat::{
    ChatCall, ChatScript, TEXTS_FAULTS, account_number, card_found, contact, key, number, request,
    request_list, request_texts, unreadable_list,
};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{
    DeleteManyPress, FieldForm, ShellControl, StrangersPress, erase_chat_form, request_form,
};
use crate::test_probes::{
    assert_line_shows_text, assert_only_user_colours, assert_slot_shows_text,
    assert_stranger_name_shows_text, assert_takes_nothing_from_outside, classes_of, declarations,
    english, escaped, has_rule_for, rule_body,
};
use crate::text::Language;
use crate::text::arguments::Counted;
use crate::text::history::full;
use crate::text::requests::{accept, compare, delete, entry, list, request as one, setting};
use crate::text::shell::{chat, time};
use crate::text::{Key, NoArgs};

/// A message that is in no text of ours.
const HELLO: &str = "Hola, te escribo";

/// A name that is in no text of ours.
const NAME: &str = "Zorro";

/// 12 November 2026, 10:00 UTC, as the store counts it.
const SEEN_MS: u64 = 1_794_477_600_000;

/// The request of `byte` named [`NAME`], with the trust `trust`.
fn named(byte: u8, trust: RequestTrust) -> RequestLine {
    RequestLine {
        trust,
        ..request(byte, Some(NAME), SEEN_MS)
    }
}

/// `shell` after `event`, which the model takes.
fn after(mut shell: Shell, event: ShellEvent) -> Shell {
    let outcome = shell.apply(event);
    assert!(matches!(outcome, Outcome::Moved(_)), "refused: {outcome:?}");
    shell
}

/// `shell` after the press of `event`.
fn pressed(shell: Shell, event: UserEvent) -> Shell {
    after(shell, ShellEvent::User(event))
}

/// The page over the list `list`.
fn page_of(list: RequestList) -> Shell {
    let mut shell = open_with_two();
    shell.requests.list = Some(list);
    pressed(shell, UserEvent::RequestsPressed)
}

/// The page over the requests `rows`.
fn page(rows: Vec<RequestLine>) -> Shell {
    page_of(request_list(rows))
}

/// The page with one request of the trust `trust`, chosen, whose one message
/// was read.
fn chosen(trust: RequestTrust) -> Shell {
    chosen_with(trust, Texts::Held(request_texts(&[(SEEN_MS, HELLO)])))
}

/// As [`chosen`], with its messages at `texts`.
pub(super) fn chosen_with(trust: RequestTrust, texts: Texts) -> Shell {
    let shell = pressed(
        page(vec![named(11, trust)]),
        UserEvent::RequestPressed(key(11)),
    );
    holding(shell, texts)
}

/// `shell` with the messages of its chosen request at `texts`, and nothing
/// being read.
pub(super) fn holding(mut shell: Shell, texts: Texts) -> Shell {
    shell.strangers = Strangers {
        read: Setting::Known(false),
        ..Strangers::unread()
    };
    let Main::Requests(pane) = shell.main_mut() else {
        panic!("not on the requests");
    };
    pane.reading = None;
    let chosen = pane.chosen.as_mut().expect("a request is chosen");
    chosen.due = false;
    chosen.texts = texts;
    shell
}

/// The page with one chosen request of changed keys, whose comparison is at
/// `check` over the number `number`.
fn comparing(number: Number, check: Check) -> Shell {
    let mut shell = chosen(RequestTrust::KeysChanged);
    let Main::Requests(pane) = shell.main_mut() else {
        panic!("not on the requests");
    };
    let chosen = pane.chosen.as_mut().expect("a request is chosen");
    chosen.number = number;
    chosen.check = check;
    shell
}

/// The page that says `said`.
fn saying(said: Said) -> Shell {
    let mut shell = page(vec![]);
    let Main::Requests(pane) = shell.main_mut() else {
        panic!("not on the requests");
    };
    pane.said = Some(said);
    shell
}

/// The page with one chosen request of the trust `trust` and the question
/// `ask` over it.
fn asked(trust: RequestTrust, ask: impl FnOnce(RequestLine) -> RequestAsk) -> Shell {
    let mut shell = chosen(trust);
    shell.request_ask = Some(ask(named(11, trust)));
    shell
}

/// Each question, open over the page, with its name.
pub(super) fn each_question() -> Vec<(&'static str, Shell)> {
    let start = chosen(RequestTrust::NotCompared);
    vec![
        (
            "accept a request",
            pressed(start.clone(), UserEvent::RequestAcceptPressed),
        ),
        (
            "delete a request",
            pressed(start.clone(), UserEvent::RequestDeletePressed),
        ),
        (
            "delete all requests",
            pressed(start.clone(), UserEvent::RequestDeleteAllPressed),
        ),
        (
            "delete the requests that cannot be read",
            pressed(beside(start, 2), UserEvent::RequestDeleteUnreadablePressed),
        ),
    ]
}

/// `shell` with three requests more that cannot be read, of which `deletable` can
/// be deleted.
fn beside(mut shell: Shell, deletable: usize) -> Shell {
    let rows = shell.requests.rows().to_vec();
    shell.requests.list = Some(unreadable_list(rows, 3, deletable));
    shell
}

/// What a deletion of many came to: the three counts.
const fn counts(deleted: usize, unreadable: usize, gone: usize) -> RequestsDeleted {
    RequestsDeleted {
        deleted,
        unreadable,
        gone,
    }
}

/// `count` requests of the list, or of those that cannot be read.
fn sets(count: usize) -> [RequestSet; 2] {
    let rows = (0..count).map(|_| request(12, None, SEEN_MS).key());
    [
        RequestSet::Listed(rows.collect()),
        RequestSet::Unreadable(unreadable_list(vec![], count, count).deletable),
    ]
}

/// Every state the page draws for a sender of the trust `trust`, before an
/// accept, with a name for a failed assertion.
fn states_of(trust: RequestTrust) -> Vec<(String, Shell)> {
    let mut states = vec![
        (format!("list {trust:?}"), page(vec![named(11, trust)])),
        (format!("chosen {trust:?}"), chosen(trust)),
    ];
    let mut faults: Vec<Option<AcceptFault>> = vec![None];
    faults.extend(ACCEPT_FAULTS.iter().copied().map(Some));
    for fault in faults {
        states.push((
            format!("accept {trust:?} {fault:?}"),
            asked(trust, |line| RequestAsk::Accept { line, fault }),
        ));
    }
    states.push((
        format!("accepting {trust:?}"),
        asked(trust, |line| RequestAsk::Accepting {
            line,
            op: Op::new(9),
        }),
    ));
    states.push((
        format!("delete {trust:?}"),
        asked(trust, |line| RequestAsk::Delete { line, fault: None }),
    ));
    states.push((
        format!("deleting {trust:?}"),
        asked(trust, |line| RequestAsk::Deleting {
            line,
            op: Op::new(9),
        }),
    ));
    states
}

/// The page of a request of `name` whose comparison just ended in a match.
pub(super) fn matched(name: &str) -> Shell {
    let line = RequestLine {
        trust: RequestTrust::Compared,
        ..request(11, Some(name), SEEN_MS)
    };
    let shell = pressed(page(vec![line]), UserEvent::RequestPressed(key(11)));
    let mut shell = holding(shell, Texts::Held(RequestTexts::default()));
    let Main::Requests(pane) = shell.main_mut() else {
        panic!("not on the requests");
    };
    pane.chosen.as_mut().expect("a request is chosen").check = Check::Done;
    shell
}

/// A match on the page, and the add dialog over it: at rest and while a contact
/// is added.
pub(super) fn matched_states() -> Vec<(String, Shell)> {
    let over = |step| {
        let card = AddPhase::CardRead {
            card: card_found(5),
            step,
        };
        changed(matched(NAME), |shell| {
            shell.add = super::add::flow(Way::Card, card).add;
        })
    };
    vec![
        ("matched".to_owned(), matched(NAME)),
        ("matched, add dialog".to_owned(), over(AddStep::Preview)),
        (
            "matched, adding".to_owned(),
            over(AddStep::Adding(Op::new(0))),
        ),
    ]
}

/// The question about the accept of a request of `name`: before its call, while
/// it runs as the operation 0, and after it was refused.
pub(super) fn accept_stages(name: &str) -> [Shell; 3] {
    let line = request(11, Some(name), SEEN_MS);
    let shell = pressed(page(vec![line.clone()]), UserEvent::RequestPressed(key(11)));
    let shell = holding(shell, Texts::Held(RequestTexts::default()));
    let accept = |fault| RequestAsk::Accept {
        line: line.clone(),
        fault,
    };
    let runs = RequestAsk::Accepting {
        line: line.clone(),
        op: Op::new(0),
    };
    [accept(None), runs, accept(Some(AcceptFault::Refused))]
        .map(|ask| changed(shell.clone(), |shell| shell.request_ask = Some(ask)))
}

/// Every state of the page, the panel and the questions.
pub(super) fn every_state() -> Vec<(String, Shell)> {
    let mut states = Vec::new();
    for trust in [
        RequestTrust::NotCompared,
        RequestTrust::Compared,
        RequestTrust::KeysChanged,
    ] {
        states.extend(states_of(trust));
    }
    states.push(("empty".to_owned(), page(vec![])));
    for read in SETTINGS {
        let mut shell = page(vec![]);
        shell.strangers.read = read;
        states.push((format!("empty {read:?}"), shell));
    }
    states.extend(texts_states());
    states.push(("unreadable alone".to_owned(), page_of(unreadable(vec![]))));
    states.push((
        "unreadable and a row".to_owned(),
        page_of(unreadable(vec![request(12, None, SEEN_MS)])),
    ));
    states.push((
        "unreadable alone that can be deleted".to_owned(),
        beside(page(vec![]), 1),
    ));
    states.push((
        "unreadable that can be deleted and a row".to_owned(),
        beside(page(vec![named(11, RequestTrust::NotCompared)]), 3),
    ));
    let mut first = open_with_two();
    first.requests.loading = Some(Op::new(3));
    states.push((
        "first read".to_owned(),
        pressed(first, UserEvent::RequestsPressed),
    ));
    for &fault in LIST_FAULTS {
        let mut shell = page(vec![named(11, RequestTrust::NotCompared)]);
        shell.requests.fault = Some(fault);
        states.push((format!("list {fault:?}"), shell));
    }
    let mut checks = vec![Check::Typing, Check::Checking(Op::new(4))];
    checks.extend(NUMBER_FAULTS.iter().copied().map(Check::Refused));
    for check in checks {
        for shown in [
            Number::Loading(Op::new(5)),
            Number::Shown(number()),
            Number::Failed(NumberFault::Unclassified),
        ] {
            let name = format!("comparing {check:?} {shown:?}");
            states.push((name, comparing(shown, check)));
        }
    }
    states.extend(ends_and_deletions());
    states
}

/// What the page says after an answer, and each question about a deletion.
fn ends_and_deletions() -> Vec<(String, Shell)> {
    let mut states = Vec::new();
    for said in [
        Said::Accepted(Accepted::default()),
        Said::Accepted(Accepted {
            no_reply: true,
            removed: 1,
            texts: 0,
            not_kept: true,
        }),
        Said::Accepted(Accepted {
            no_reply: false,
            removed: 2,
            texts: 3,
            not_kept: false,
        }),
        Said::Deleted,
        Said::DeletedMany(counts(1, 0, 1)),
        Said::DeletedMany(counts(2, 1, 0)),
        Said::DeletedMany(counts(0, 2, 0)),
        Said::Gone,
    ] {
        states.push((format!("said {said:?}"), saying(said)));
    }
    for &fault in REQUEST_DELETE_FAULTS {
        let fault = Some(fault);
        states.push((
            format!("delete {fault:?}"),
            asked(RequestTrust::NotCompared, |line| RequestAsk::Delete {
                line,
                fault,
            }),
        ));
        for requests in sets(3) {
            states.push((
                format!("delete {requests:?} {fault:?}"),
                asked(RequestTrust::NotCompared, |_| RequestAsk::DeleteMany {
                    requests,
                    fault,
                }),
            ));
        }
    }
    for requests in [sets(1), sets(3)].concat() {
        states.push((
            format!("delete {requests:?}"),
            asked(RequestTrust::NotCompared, |_| RequestAsk::DeleteMany {
                requests: requests.clone(),
                fault: None,
            }),
        ));
        states.push((
            format!("deleting {requests:?}"),
            asked(RequestTrust::NotCompared, |_| RequestAsk::DeletingMany {
                requests,
                op: Op::new(9),
            }),
        ));
    }
    states
}

/// Every state of the setting that refuses strangers.
const SETTINGS: [Setting; 4] = [
    Setting::NotRead,
    Setting::Known(false),
    Setting::Known(true),
    Setting::Failed(StrangersFault::Damaged),
];

/// The messages `count` of a request, and whether some were not kept.
fn texts_of(count: usize, not_kept: bool) -> Texts {
    let held: Vec<(u64, &str)> = (0..count).map(|_| (SEEN_MS, HELLO)).collect();
    Texts::Held(RequestTexts {
        not_kept,
        ..request_texts(&held)
    })
}

/// The chosen request with its messages in each state, and with the notice of a
/// full history.
fn texts_states() -> Vec<(String, Shell)> {
    let mut texts = vec![Texts::Reading];
    texts.extend(TEXTS_FAULTS.iter().copied().map(Texts::Failed));
    for count in [0, 1, 3] {
        for not_kept in [false, true] {
            texts.push(texts_of(count, not_kept));
        }
    }
    let mut states = Vec::new();
    for texts in texts {
        for trust in [
            RequestTrust::NotCompared,
            RequestTrust::Compared,
            RequestTrust::KeysChanged,
        ] {
            let name = format!("texts {trust:?} {texts:?}");
            states.push((name, chosen_with(trust, texts.clone())));
        }
    }
    let mut first = chosen(RequestTrust::NotCompared);
    let Main::Requests(pane) = first.main_mut() else {
        panic!("not on the requests");
    };
    pane.full = true;
    pane.firsts = vec![First {
        key: named(11, RequestTrust::NotCompared).key(),
        line: Some(MessageText::new(HELLO.to_owned())),
        read: true,
    }];
    states.push(("first line and full history".to_owned(), first));
    states
}

/// The list `rows` with two requests this device cannot read and no deletion
/// removes.
fn unreadable(rows: Vec<RequestLine>) -> RequestList {
    unreadable_list(rows, 2, 0)
}

/// The opening tag of the text button that submits the form of `control`.
#[track_caller]
fn button_of(html: &str, control: ShellControl) -> String {
    let form = format!("form=\"{}\"", control.form().expect("a fixed form"));
    html.split("<button")
        .skip(1)
        .map(|tail| tail.split('>').next().unwrap_or_default())
        .find(|tag| tag.contains(&form) && tag.contains("class=\"button "))
        .unwrap_or_else(|| panic!("no button of {control:?} in {html}"))
        .to_owned()
}

/// Whether the page has the form of `control`.
fn offers(run: &Run, control: ShellControl) -> bool {
    run.page.shows_id(control.form().expect("a fixed form"))
}

/// The entry of the side column in `html`.
fn entry_of(html: &str) -> &str {
    let start = html.find("requests-entry\"").expect("the entry");
    let end = html[start..].find("</form>").expect("its form");
    &html[start..start + end]
}

/// The runtime that answers the list with `rows`.
fn script(rows: Vec<RequestLine>) -> ChatScript {
    ChatScript {
        requests: Ok(request_list(rows)),
        ..held()
    }
}

/// The shell at `start` over `script`.
fn over(start: Shell, script: ChatScript) -> Run {
    Run::with(start, script, Some(Tier::SystemLogin))
}

// ---- the entry ----------------------------------------------------------------

#[test]
fn the_entry_says_how_many_wait_and_never_none_before_that_is_known() {
    let with = |rows: usize| {
        let mut shell = open_with_two();
        let rows = (0..rows).map(|_| request(12, None, 1)).collect();
        shell.requests.list = Some(request_list(rows));
        shell
    };
    for (count, line) in [(0, "None"), (1, "1 waiting"), (3, "3 waiting")] {
        let html = Run::at(with(count)).html();
        let entry = entry_of(&html);
        assert!(entry.contains(&say(entry::TITLE)), "{entry}");
        assert!(entry.contains(&format!(">{line}</span>")), "{entry}");
    }
    let mut failed = with(3);
    failed.requests.fault = Some(ListFault::Store);
    let mut unknown = with(0);
    unknown.requests.list = Some(unreadable(vec![]));
    let opening = open_with_two();
    for shell in [failed, unknown, opening] {
        let html = Run::at(shell).html();
        assert!(!entry_of(&html).contains("requests-entry-count"), "{html}");
    }
}

#[test]
fn the_entry_is_off_until_the_requests_are_read_and_opens_the_page() {
    let html = Run::at(open_with_two()).html();
    assert!(entry_of(&html).contains("disabled"), "{html}");
    let mut shell = open_with_two();
    shell.requests.list = Some(request_list(vec![]));
    let mut run = Run::at(shell);
    assert!(!entry_of(&run.html()).contains("disabled"));
    assert!(run.press(ShellControl::Requests));
    assert!(matches!(run.model().main(), Main::Requests(_)));
    assert!(entry_of(&run.html()).contains("chat-row open"));
}

// ---- the list -----------------------------------------------------------------

#[test]
fn a_row_shows_the_name_the_account_number_the_time_and_the_state() {
    let html = Run::at(page(vec![
        named(11, RequestTrust::NotCompared),
        request(12, None, SEEN_MS - 2 * 24 * 3_600_000),
    ]))
    .html();
    assert!(html.contains(&format!("<bdi>{NAME}</bdi>")), "{html}");
    for byte in [11, 12] {
        assert!(html.contains(account_number(byte).text()), "{html}");
    }
    // By the clock of the window, as the rows of the chats: today, and two days before.
    let today = format!(
        "{} {}",
        say(one::RECEIVED_TODAY),
        said_clock(SEEN_MS, UtcOffset::UTC)
    );
    assert!(html.contains(&today), "{html}");
    assert!(
        html.contains("Received on Tuesday, 10 November 2026"),
        "{html}"
    );
    assert_eq!(html.matches(&say(one::NOT_CONFIRMED)).count(), 2, "{html}");
    assert_eq!(html.matches(&say(one::NO_NAME)).count(), 1, "{html}");
    assert!(html.contains(&say(list::NO_NOTIFY)), "{html}");
}

#[test]
fn a_request_is_not_a_chat_and_a_chat_is_not_a_request() {
    let html = Run::at(page(vec![named(11, RequestTrust::NotCompared)])).html();
    let (side, main) = html.split_once("<main").expect("the main pane");
    assert!(!side.contains(NAME), "{side}");
    assert!(side.contains("<bdi>Ada</bdi>"), "{side}");
    assert!(!main.contains("<bdi>Ada</bdi>"), "{main}");
}

#[test]
fn a_list_that_is_read_once_more_stays_with_its_actions() {
    let mut shell = chosen(RequestTrust::NotCompared);
    for _ in 0..2 {
        let changed = ShellEvent::Runtime(ChatEvent::RequestsChanged { from: None });
        assert!(matches!(shell.apply(changed), Outcome::Moved(_)));
    }
    assert!(shell.requests.loading.is_some());
    let run = Run::at(shell);
    assert!(!run.html().contains(&say(list::LOADING)));
    for control in [
        ShellControl::RequestAccept,
        ShellControl::RequestDelete,
        ShellControl::RequestDeleteMany(DeleteManyPress::All),
    ] {
        assert!(offers(&run, control), "{control:?}");
    }
}

#[test]
fn delete_all_is_offered_only_over_a_row() {
    let run = Run::at(page(vec![named(11, RequestTrust::NotCompared)]));
    assert!(offers(
        &run,
        ShellControl::RequestDeleteMany(DeleteManyPress::All)
    ));
    for shell in [page(vec![]), page_of(unreadable(vec![]))] {
        let run = Run::at(shell);
        assert!(!offers(
            &run,
            ShellControl::RequestDeleteMany(DeleteManyPress::All)
        ));
        assert!(!run.html().contains(&say(list::DELETE_ALL)));
    }
}

#[test]
fn delete_what_cannot_be_read_is_offered_when_one_of_them_can_be_deleted() {
    let row = || vec![named(11, RequestTrust::NotCompared)];
    for rows in [vec![], row()] {
        for deletable in [0, 1, 2] {
            let start = beside(page(rows.clone()), deletable);
            let asked = RequestSet::Unreadable(start.requests.deletable().to_vec());
            let runtime = ChatScript {
                delete_requests: Ok(counts(deletable, 0, 0)),
                ..script(rows.clone())
            };
            let mut run = over(start, runtime);
            let html = run.html();
            let (_, line) = html
                .split_once("<div class=\"requests-unreadable\">")
                .expect("the line that counts them");
            let (line, _) = line.split_once("</div>").expect("its end");
            assert!(line.contains("3 requests cannot be read on this device"));
            let button = "Delete what cannot be read";
            assert_eq!(line.contains(button), deletable > 0, "{line}");
            assert_eq!(html.matches(button).count(), usize::from(deletable > 0));
            let control = ShellControl::RequestDeleteMany(DeleteManyPress::Unreadable);
            assert_eq!(offers(&run, control), deletable > 0);
            if deletable == 0 {
                continue;
            }
            assert!(run.press(control));
            let title = match deletable {
                1 => "Delete 1 request that cannot be read?",
                _ => "Delete 2 requests that cannot be read?",
            };
            assert!(run.html().contains(title), "{}", run.html());
            assert!(run.press(ShellControl::RequestConfirm));
            assert!(run.chat.calls().contains(&ChatCall::DeleteRequests(asked)));
            // No row went before the list was read again, and none after it.
            assert_eq!(run.model().requests.rows(), rows);
        }
    }
}

#[test]
fn an_empty_list_says_so_and_never_while_a_request_cannot_be_read() {
    let html = Run::at(page(vec![])).html();
    assert!(html.contains(&say(list::EMPTY_TITLE)), "{html}");
    let html = Run::at(page_of(unreadable(vec![]))).html();
    assert!(!html.contains(&say(list::EMPTY_TITLE)), "{html}");
    assert!(
        html.contains("2 requests cannot be read on this device"),
        "{html}"
    );
}

#[test]
fn a_list_that_could_not_be_read_says_so_and_try_again_reads_it() {
    let mut shell = page(vec![]);
    shell.requests.list = None;
    shell.requests.fault = Some(ListFault::Store);
    let mut run = over(shell, script(vec![named(11, RequestTrust::NotCompared)]));
    let html = run.html();
    assert!(html.contains(&say(list::FAILED_TITLE)), "{html}");
    assert!(!html.contains(&say(list::EMPTY_TITLE)), "{html}");
    assert!(run.press(ShellControl::RequestsRetry));
    assert!(run.chat.calls().contains(&ChatCall::Requests));
    let html = run.html();
    assert!(!html.contains(&say(list::FAILED_TITLE)), "{html}");
    assert!(html.contains(NAME), "{html}");
}

#[test]
fn a_new_request_is_a_row_and_a_count_and_nothing_else_moves() {
    let mut start = open_with_two();
    start.requests.list = Some(request_list(vec![]));
    let mut runtime = script(vec![named(11, RequestTrust::NotCompared)]);
    runtime
        .events
        .push_back(ChatEvent::RequestsChanged { from: None });
    let mut run = over(start, runtime);
    run.page.redraw();
    let html = run.html();
    assert_eq!(*run.model().main(), Main::Home);
    assert!(entry_of(&html).contains("1 waiting"), "{html}");
    assert!(!html.contains(NAME), "{html}");
    assert!(!html.contains("role=\"status\""), "{html}");
}

// ---- the panel, the comparison and the accept ----------------------------------

#[test]
fn a_row_opens_the_panel_with_the_number_read_group_by_group() {
    let mut run = Run::at(page(vec![named(11, RequestTrust::NotCompared)]));
    assert!(!run.html().contains("request-panel"));
    assert!(run.page.submit(&request_form(0), &[]));
    let html = run.html();
    let (_, panel) = html.split_once("request-panel").expect("the panel");
    assert!(panel.contains(&say(one::NAME_NOTE)), "{panel}");
    assert!(panel.contains(account_number(11).text()), "{panel}");
    assert!(panel.contains("tabindex=\"0\""), "{panel}");
    assert!(panel.contains("lang=\"en\""), "{panel}");
    assert!(panel.contains(&say(one::ACCEPT_HINT)), "{panel}");
    // A request with no name says nothing about who chose it.
    let nameless = pressed(
        page(vec![request(12, None, SEEN_MS)]),
        UserEvent::RequestPressed(key(12)),
    );
    let html = Run::at(nameless).html();
    assert!(!html.contains(&say(one::NAME_NOTE)), "{html}");
}

#[test]
fn the_question_that_accepts_says_what_the_owner_of_the_node_of_the_sender_sees() {
    for (language, line) in super::add::PERSON_NODE {
        for shell in accept_stages(NAME) {
            let html = Run::speaking(shell, language).html();
            assert!(super::add::nodes_note(&html).contains(line), "{html}");
        }
    }
    // The other questions lead to no node.
    for (what, shell) in each_question() {
        let html = Run::at(shell).html();
        let accepts = html.contains(&say(accept::TITLE));
        assert_eq!(html.contains("dialog-nodes"), accepts, "{what}: {html}");
    }
}

#[test]
fn accept_asks_first_then_accepts_that_request_and_says_what_it_did() {
    let mut run = over(chosen(RequestTrust::NotCompared), script(vec![]));
    run.chat.rewrite(|script| {
        script.contacts = Ok(ContactPage {
            rows: vec![contact(11, NAME)],
            unreadable: 0,
            more: None,
        });
    });
    assert!(run.press(ShellControl::RequestAccept));
    let html = run.html();
    assert!(html.contains(&say(accept::TITLE)), "{html}");
    assert!(html.contains(&say(accept::BODY)), "{html}");
    assert!(!run.chat.calls().contains(&ChatCall::AcceptRequest(
        named(11, RequestTrust::NotCompared).key()
    )));
    assert!(run.press(ShellControl::RequestConfirm));
    let calls = run.chat.calls();
    let accepts = [
        ChatCall::AcceptRequest(named(11, RequestTrust::NotCompared).key()),
        ChatCall::Requests,
    ];
    assert!(calls.windows(2).any(|pair| pair == accepts), "{calls:?}");
    // The contacts are read next, and the chats last.
    assert!(
        matches!(calls[..], [.., ChatCall::Contacts(..), ChatCall::Chats(..)]),
        "{calls:?}"
    );
    let html = run.html();
    assert!(!html.contains("role=\"dialog\""), "{html}");
    assert!(html.contains(&say(accept::ACCEPTED_NO_TEXT)), "{html}");
    // The sender is a chat now, and no request.
    assert!(run.model().holds(key(11)));
    assert_eq!(run.model().requests.rows(), []);
}

#[test]
fn an_accept_tells_the_reply_that_was_not_made_and_the_messages_it_deleted() {
    let reply = say(accept::ACCEPTED_NO_REPLY);
    let removed = |count| {
        let told = english().words(accept::ACCEPTED_REMOVED, &Counted { count });
        escaped(&told.to_string())
    };
    for (no_reply, count) in [(false, 0), (true, 0), (false, 1), (true, 2)] {
        let done = Accepted {
            no_reply,
            removed: count,
            texts: count,
            not_kept: false,
        };
        let html = Run::at(saying(Said::Accepted(done))).html();
        // The first line is always there: the person is in.
        let first = html.find(&say(accept::ACCEPTED_NO_TEXT));
        assert!(first.is_some(), "{done:?}: {html}");
        let second = html.find(&reply);
        assert_eq!(second.is_some(), no_reply, "{done:?}: {html}");
        let third = [1, 2].map(|told| html.find(&removed(told)));
        assert_eq!(third[0].is_some(), count == 1, "{done:?}: {html}");
        assert_eq!(third[1].is_some(), count == 2, "{done:?}: {html}");
        if let (Some(second), Some(third)) = (second, third[1]) {
            assert!(first < Some(second) && second < third, "{html}");
        }
    }
}

#[test]
fn a_request_whose_messages_cannot_be_read_leaves_try_again_and_the_deletion() {
    let runtime = ChatScript {
        accept: Err(AcceptFault::Unreadable),
        ..script(vec![named(11, RequestTrust::NotCompared)])
    };
    let mut run = over(chosen(RequestTrust::NotCompared), runtime);
    assert!(run.press(ShellControl::RequestAccept));
    assert!(run.press(ShellControl::RequestConfirm));
    let html = run.html();
    assert!(button_of(&html, ShellControl::RequestConfirm).contains("disabled"));
    assert!(run.press(ShellControl::RequestCancel));
    let html = run.html();
    assert!(html.contains(&say(one::TEXTS_NOT_READ)), "{html}");
    assert!(button_of(&html, ShellControl::RequestAccept).contains("disabled"));
    assert!(!button_of(&html, ShellControl::RequestDelete).contains("disabled"));
    // Every read that failed says the same, with no reason that is not known.
    for &fault in TEXTS_FAULTS {
        let failed = chosen_with(RequestTrust::NotCompared, Texts::Failed(fault));
        let html = Run::at(failed).html();
        assert!(html.contains(&say(one::TEXTS_NOT_READ)), "{fault:?}");
        assert!(!html.contains("damaged"), "{fault:?}");
        assert!(button_of(&html, ShellControl::RequestAccept).contains("disabled"));
        assert!(!button_of(&html, ShellControl::RequestDelete).contains("disabled"));
    }
    // "Try again" reads them, and the accept is on again.
    let failed = Texts::Failed(TextsFault::Unclassified);
    let mut run = Run::at(chosen_with(RequestTrust::NotCompared, failed));
    assert!(run.press(ShellControl::RequestTextsRetry));
    let html = run.html();
    assert!(!html.contains(&say(one::TEXTS_NOT_READ)), "{html}");
    assert!(!button_of(&html, ShellControl::RequestAccept).contains("disabled"));
}

#[test]
fn a_refused_accept_stays_in_the_question_with_its_reason() {
    for &fault in ACCEPT_FAULTS {
        let line = named(11, RequestTrust::NotCompared);
        let runtime = ChatScript {
            accept: Err(fault),
            ..script(vec![line])
        };
        let mut run = over(chosen(RequestTrust::NotCompared), runtime);
        assert!(run.press(ShellControl::RequestAccept));
        assert!(run.press(ShellControl::RequestConfirm));
        let html = run.html();
        if fault == AcceptFault::HistoryFull {
            // Said on the page, beside the two ways to make room.
            let (title, text) = notice_said(history::full_notice(Full::Accept));
            assert!(html.contains(&escaped(&title)), "{html}");
            assert!(html.contains(&escaped(&text)), "{html}");
            assert!(offers(&run, ShellControl::KeepFewer));
            assert!(!html.contains("role=\"dialog\""), "{html}");
            assert_eq!(run.model().requests.rows().len(), 1);
            continue;
        }
        let (title, text) = notice_said(strings::accept_fault(fault));
        assert!(html.contains(&escaped(&title)), "{fault:?}: {html}");
        assert!(html.contains(&escaped(&text)), "{fault:?}: {html}");
        assert_eq!(
            html.contains("role=\"dialog\""),
            fault != AcceptFault::Gone,
            "{fault:?}"
        );
        assert!(!html.contains(&say(accept::ACCEPTED_NO_TEXT)), "{fault:?}");
        assert_eq!(run.model().requests.rows().len(), 1, "{fault:?}");
    }
}

/// The page of a request whose accept found no room in the history, on a device
/// whose contacts are `contacts` and which holds no other chat.
fn accept_without_room(contacts: Vec<ContactLine>) -> Run {
    let mut start = chosen(RequestTrust::NotCompared);
    start.contacts.rows.clone_from(&contacts);
    let runtime = ChatScript {
        accept: Err(AcceptFault::HistoryFull),
        contacts: Ok(ContactPage {
            rows: contacts,
            ..ContactPage::default()
        }),
        ..script(vec![named(11, RequestTrust::NotCompared)])
    };
    let mut run = over(start, runtime);
    assert!(run.press(ShellControl::RequestAccept));
    assert!(run.press(ShellControl::RequestConfirm));
    assert!(run.html().contains(&say(full::ACCEPT_TITLE)));
    run
}

#[test]
fn an_accept_without_room_offers_the_list_of_chats_and_stays_on_the_request() {
    let mut run = accept_without_room(vec![contact(1, "Ada"), contact(2, "Bruno")]);
    let html = run.html();
    // The two ways out, each a button with its form. No chat is open, so there
    // is no "this chat" to delete.
    for control in [ShellControl::ErasePick, ShellControl::KeepFewer] {
        assert!(offers(&run, control), "{control:?}: {html}");
        assert!(!button_of(&html, control).contains("disabled"));
    }
    assert!(!offers(&run, ShellControl::EraseThis), "{html}");
    assert!(!html.contains(&say(full::ACTION_DELETE_THIS)), "{html}");
    // The history of a chat is deleted: the same request is open, and the
    // notice is gone.
    assert!(run.press(ShellControl::ErasePick));
    assert!(run.page.submit(&erase_chat_form(1), &[]));
    assert!(run.press(ShellControl::EraseConfirm));
    assert!(run.chat.calls().contains(&ChatCall::DeleteHistory(key(2))));
    run.page.redraw();
    let Main::Requests(pane) = run.model().main().clone() else {
        panic!("the page of the requests is open");
    };
    let open = pane.chosen.expect("the request is open");
    assert_eq!(open.line, named(11, RequestTrust::NotCompared));
    let html = run.html();
    assert!(!html.contains(&say(full::ACCEPT_TITLE)), "{html}");
    assert!(!offers(&run, ShellControl::ErasePick), "{html}");
    assert!(offers(&run, ShellControl::RequestAccept), "{html}");
}

#[test]
fn an_accept_without_room_on_a_device_with_no_chat_offers_the_retention_only() {
    let run = accept_without_room(Vec::new());
    let html = run.html();
    assert!(offers(&run, ShellControl::KeepFewer), "{html}");
    assert!(!button_of(&html, ShellControl::KeepFewer).contains("disabled"));
    // Neither the button nor its form.
    for (control, label) in [
        (ShellControl::ErasePick, full::ACTION_DELETE_ANY),
        (ShellControl::EraseThis, full::ACTION_DELETE_THIS),
    ] {
        assert!(!offers(&run, control), "{control:?}: {html}");
        assert!(!html.contains(&say(label)), "{control:?}: {html}");
    }
}

#[test]
fn changed_keys_turn_the_accept_off_and_offer_the_comparison_first() {
    let html = Run::at(chosen(RequestTrust::KeysChanged)).html();
    assert!(html.contains(&say(one::KEYS_TITLE)), "{html}");
    assert!(html.contains(&say(one::KEYS_WAIT)), "{html}");
    assert!(button_of(&html, ShellControl::RequestAccept).contains("disabled"));
    assert!(!button_of(&html, ShellControl::RequestDelete).contains("disabled"));
    assert!(button_of(&html, ShellControl::Compare).contains("primary"));
    // The control: with no mark the accept is the main action, and there is no comparison.
    let run = Run::at(chosen(RequestTrust::NotCompared));
    let html = run.html();
    let button = button_of(&html, ShellControl::RequestAccept);
    assert!(!button.contains("disabled") && button.contains("primary"));
    assert!(!offers(&run, ShellControl::Compare));
    // Keys that change under the open question turn its button off too.
    let changed = asked(RequestTrust::KeysChanged, |line| RequestAsk::Accept {
        line,
        fault: None,
    });
    let html = Run::at(changed).html();
    assert!(button_of(&html, ShellControl::RequestConfirm).contains("disabled"));
}

/// Measured in a window of 960 by 640 on `WebKitGTK`: four groups in a row were
/// cut at the right edge.
#[test]
fn in_a_narrow_window_the_whole_number_fits_in_the_panel() {
    let sheet = sheet();
    let (_, narrow) = sheet
        .split_once("@media (max-width: 1080px) {")
        .expect("the rules of a narrow window");
    let selector = ".request-panel .safety-number";
    let body = rule_body(narrow, selector).expect("the rule of the number");
    let wanted = ["grid-template-columns: repeat(3, max-content)"];
    assert_eq!(declarations(&body), wanted);
}

#[test]
fn a_number_that_matches_turns_the_accept_on_and_is_said_once() {
    let runtime = ChatScript {
        number: Ok(number()),
        verify: Ok(Trust::Verified),
        ..script(vec![named(11, RequestTrust::Compared)])
    };
    let mut run = over(chosen(RequestTrust::KeysChanged), runtime);
    assert!(run.press(ShellControl::Compare));
    let html = run.html();
    assert!(html.contains(&say(compare::TITLE)), "{html}");
    assert!(html.contains("safety-number"), "{html}");
    assert_eq!(region(&html), "");
    let field = FieldForm::Number;
    assert!(run.page.submit(field.form(), &[(field.field(), "12345")]));
    let typed = TypedNumber::new("12345".to_owned());
    assert!(run.chat.calls().contains(&ChatCall::Verify(key(11), typed)));
    let html = run.html();
    assert_eq!(region(&html), format!("<p>{}</p>", say(one::MATCHED_TITLE)));
    assert_eq!(html.matches(&say(one::MATCHED_TITLE)).count(), 1, "{html}");
    assert_shows_the_match(&html);
    // The next press ends it, and no dialog that closes brings it back.
    assert!(run.press(ShellControl::NewMessage));
    assert_eq!(region(&run.html()), "");
    assert!(run.press(ShellControl::CloseAdd));
    let html = run.html();
    assert_eq!(region(&html), "");
    assert_shows_the_match(&html);
    // After another start of the app the words are the ones of the stored trust.
    let html = Run::at(chosen(RequestTrust::Compared)).html();
    assert!(html.contains(&say(one::COMPARED)), "{html}");
    assert!(html.contains(&say(one::MATCHED_TEXT)), "{html}");
    assert!(!html.contains(&say(one::MATCHED_TITLE)), "{html}");
}

#[test]
fn the_comparison_says_where_the_sender_finds_the_number_and_never_their_name() {
    let english = [
        "Ask the sender for the safety number in their app.",
        "Where do they find it?",
        "In their chat with you: Chat details, then the row about the number.",
        "That chat is there once they have added you or accepted your request.",
        "They may see you as</span> <bdi>Sam Rivera</bdi>",
        "<form",
    ];
    let spanish = [
        "Pide a quien escribe el número de seguridad que ve en su aplicación.",
        "¿Dónde lo encuentra la otra persona?",
        "En su chat contigo: Detalles del chat y después la fila del número.",
        "Ese chat aparece cuando te ha añadido o ha aceptado tu solicitud.",
        "Puede que te vea como</span> <bdi>Sam Rivera</bdi>",
        "<form",
    ];
    for number in [Number::Loading(Op::new(4)), Number::Shown(number())] {
        for check in [
            Check::Typing,
            Check::Checking(Op::new(4)),
            Check::Refused(NumberFault::Mismatch),
        ] {
            let shell = comparing(number.clone(), check);
            for (language, wanted) in [(Language::ENGLISH, english), (Language::SPANISH, spanish)] {
                let html = Run::speaking(shell.clone(), language).html();
                let (_, compared) = html.split_once("class=\"compare\"").expect("the form");
                let places = wanted.map(|text| compared.find(text));
                assert!(places.iter().all(Option::is_some), "{places:?} {html}");
                assert!(places.is_sorted(), "{places:?} {html}");
                assert!(!compared.contains(NAME), "{html}");
            }
        }
    }
    // While the own name is not known only the line with it is missing.
    let mut nameless = comparing(Number::Shown(number()), Check::Typing);
    nameless.me = None;
    let html = Run::at(nameless).html();
    assert!(html.contains(english[2]), "{html}");
    assert!(!html.contains("They may see you as"), "{html}");
}

/// The panel says that the number was compared, and offers the accept.
#[track_caller]
fn assert_shows_the_match(html: &str) {
    assert!(html.contains(&say(one::COMPARED)), "{html}");
    assert!(html.contains(&say(one::MATCHED_TEXT)), "{html}");
    assert!(!button_of(html, ShellControl::RequestAccept).contains("disabled"));
}

/// The page while the number of its request, whose keys changed, is compared.
fn checking() -> Shell {
    comparing(Number::Shown(number()), Check::Checking(Op::new(4)))
}

/// The answer `answer` of the comparison of [`checking`].
fn compared(answer: Result<Trust, NumberFault>) -> ShellEvent {
    ShellEvent::Port(PortAnswer::Verified {
        op: Op::new(4),
        account: key(11),
        answer,
    })
}

/// The answer of the read of the requests that runs in `run`: `rows`.
#[track_caller]
fn read_again(run: &mut Run, rows: Vec<RequestLine>) {
    let op = run.model().requests.loading.expect("a read runs");
    run.apply(ShellEvent::Port(PortAnswer::RequestsLoaded {
        op,
        answer: Ok(request_list(rows)),
    }));
}

#[test]
fn a_match_that_comes_under_the_add_dialog_or_the_settings_is_shown_and_not_said() {
    for (open, close) in [
        (ShellControl::NewMessage, ShellControl::CloseAdd),
        (ShellControl::UserSettings, ShellControl::SettingsBack),
    ] {
        let mut run = Run::at(checking());
        assert!(run.press(open), "{open:?}");
        run.apply(compared(Ok(Trust::Verified)));
        let html = run.html();
        assert!(!html.contains(&say(one::MATCHED_TITLE)), "{open:?}: {html}");
        assert!(run.press(close), "{close:?}");
        let html = run.html();
        assert_eq!(region(&html), "", "{close:?}");
        assert_shows_the_match(&html);
    }
}

#[test]
fn nothing_but_the_answer_that_the_numbers_match_is_said_of_a_request() {
    let said_nothing = |run: &Run, what: &str| assert_eq!(region(&run.html()), "", "{what}");
    for fault in NUMBER_FAULTS {
        let mut run = Run::at(checking());
        run.apply(compared(Err(*fault)));
        if *fault != NumberFault::NotAContact {
            said_nothing(&run, &format!("{fault:?}"));
        }
    }
    let row = |trust| vec![named(11, trust)];
    // The keys changed while the number was compared; a list read later says that
    // an older comparison counts.
    let mut run = Run::at(checking());
    run.apply(compared(Ok(Trust::KeysChangedVerified)));
    said_nothing(&run, "changed keys");
    read_again(&mut run, row(RequestTrust::Compared));
    assert_shows_the_match(&run.html());
    said_nothing(&run, "a list that says compared");
    // A list that marks the keys as changed takes the words of a match away.
    let mut run = Run::at(checking());
    run.apply(compared(Ok(Trust::Verified)));
    assert_ne!(region(&run.html()), "");
    read_again(&mut run, row(RequestTrust::KeysChanged));
    said_nothing(&run, "a request that changed");
    // Another request arrives.
    let mut run = Run::at(chosen(RequestTrust::Compared));
    run.apply(ShellEvent::Runtime(ChatEvent::RequestsChanged {
        from: None,
    }));
    let mut rows = row(RequestTrust::Compared);
    rows.push(request(12, None, SEEN_MS));
    read_again(&mut run, rows);
    said_nothing(&run, "a request that arrives");
}

#[test]
fn a_number_that_does_not_match_says_so_in_words_that_name_nobody() {
    let html = Run::at(comparing(
        Number::Shown(number()),
        Check::Refused(NumberFault::Mismatch),
    ))
    .html();
    assert!(html.contains(&say(compare::MISMATCH_TITLE)), "{html}");
    let (_, form) = html.split_once("class=\"compare\"").expect("the form");
    assert!(!form.contains(NAME), "{form}");
}

/// The words of the main pane and of the dialog over it, in lower case.
fn words_about_the_sender(html: &str) -> String {
    let (_, main) = html.split_once("<main").expect("the main pane");
    main.to_lowercase()
}

#[test]
fn no_text_calls_a_compared_sender_unconfirmed_and_none_says_verified_before_the_accept() {
    let unconfirmed = |html: &str| {
        let words = words_about_the_sender(html);
        words.contains("not confirmed") || words.contains("unconfirmed")
    };
    for (name, shell) in states_of(RequestTrust::Compared) {
        let html = Run::at(shell).html();
        assert!(!unconfirmed(&html), "{name}: {html}");
        assert!(html.contains(&say(one::COMPARED)), "{name}: {html}");
    }
    // The control: the same states of a number nobody compared do say it.
    for (name, shell) in states_of(RequestTrust::NotCompared) {
        assert!(unconfirmed(&Run::at(shell).html()), "{name}");
    }
    for (name, shell) in every_state() {
        let words = words_about_the_sender(&Run::at(shell).html());
        assert!(!words.contains("verified"), "{name}: {words}");
    }
}

/// The panel of the chosen request in `html`.
#[track_caller]
fn panel_of(html: &str) -> &str {
    html.split_once("request-panel").expect("the panel").1
}

/// What the panel says about the messages, for each of the texts it can say.
fn said_of_the_texts(html: &str) -> Vec<Key<NoArgs>> {
    let panel = panel_of(html);
    [
        chat::LOADING,
        one::TEXTS_NOT_READ,
        one::NO_TEXT,
        one::NOT_KEPT,
        one::MESSAGE_NOTE,
        one::MESSAGES_NOTE_MANY,
        one::MESSAGE_NOT_CHECKED,
    ]
    .into_iter()
    .filter(|key| panel.contains(&escaped(&say(*key))))
    .collect()
}

#[test]
fn a_request_with_no_text_says_so_only_when_every_message_was_kept() {
    let drawn = |trust, texts| said_of_the_texts(&Run::at(chosen_with(trust, texts)).html());
    let none = RequestTrust::NotCompared;
    let compared = RequestTrust::Compared;
    let lost = Texts::Failed(TextsFault::Unreadable);
    for (trust, texts, said) in [
        (none, texts_of(0, false), vec![one::NO_TEXT]),
        (none, texts_of(0, true), vec![one::NOT_KEPT]),
        (none, texts_of(1, false), vec![one::MESSAGE_NOTE]),
        (
            none,
            texts_of(1, true),
            vec![one::NOT_KEPT, one::MESSAGE_NOTE],
        ),
        (none, texts_of(3, false), vec![one::MESSAGES_NOTE_MANY]),
        (
            none,
            texts_of(3, true),
            vec![one::NOT_KEPT, one::MESSAGES_NOTE_MANY],
        ),
        (compared, texts_of(1, false), vec![one::MESSAGE_NOT_CHECKED]),
        (compared, texts_of(3, false), vec![one::MESSAGE_NOT_CHECKED]),
        (none, Texts::Reading, vec![chat::LOADING]),
        (none, lost, vec![one::TEXTS_NOT_READ]),
    ] {
        assert_eq!(drawn(trust, texts.clone()), said, "{trust:?} {texts:?}");
    }
    // No number says how many were not kept.
    let html = Run::at(chosen_with(none, texts_of(0, true))).html();
    assert!(!say(one::NOT_KEPT).contains(char::is_numeric), "{html}");
    // The notice of a message with no sender has no marker any more.
    let mut shell = open_with_two();
    shell.unnamed = vec![LocalLine {
        number: 0,
        text: MessageText::new("hi".to_owned()),
    }];
    let html = Run::at(shell).html();
    assert!(html.contains(&say(UNNAMED.title)), "{html}");
    assert!(!html.contains("shown once"), "{html}");
}

#[test]
fn each_message_stands_under_its_arrival_and_no_word_calls_it_written_or_sent() {
    let day = 24 * 60 * 60 * 1000;
    let clock = said_clock(NOW_MS, UtcOffset::UTC);
    let texts = Texts::Held(request_texts(&[
        (NOW_MS - 9 * day, "old"),
        (NOW_MS - day, "yesterday"),
        (NOW_MS, "today"),
    ]));
    let html = Run::at(chosen_with(RequestTrust::NotCompared, texts)).html();
    let panel = panel_of(&html);
    let on = said_day(NOW_MS - 9 * day, UtcOffset::UTC);
    let times: Vec<&str> = panel
        .split("<p class=\"request-text-time\">")
        .skip(1)
        .map(|tail| tail.split("</p>").next().unwrap_or_default())
        .collect();
    let drawn = [
        format!("{on} {clock}"),
        format!("{} {clock}", say(time::YESTERDAY)),
        clock,
    ];
    assert_eq!(times, drawn, "{panel}");
    for time in times {
        let time = time.to_lowercase();
        assert!(
            !time.contains("written") && !time.contains("sent"),
            "{time}"
        );
    }
}

#[test]
fn a_message_of_a_request_shows_a_payload_as_text_in_the_row_and_the_panel() {
    // In the panel the text is whole; in the row it is the start of it.
    assert_slot_shows_text(|text| {
        let held = Texts::Held(request_texts(&[(SEEN_MS, text)]));
        Run::at(chosen_with(RequestTrust::NotCompared, held)).html()
    });
    assert_line_shows_text(|text| {
        let mut shell = chosen(RequestTrust::NotCompared);
        let Main::Requests(pane) = shell.main_mut() else {
            panic!("not on the requests");
        };
        pane.chosen = None;
        pane.firsts = vec![First {
            key: named(11, RequestTrust::NotCompared).key(),
            line: crate::text::names::cut_line(text).map(MessageText::new),
            read: true,
        }];
        Run::at(shell).html()
    });
}

#[test]
fn a_text_of_a_stranger_is_never_in_a_button_a_title_or_a_status() {
    let planted = "planted-7b1e";
    let mut shell = chosen_with(
        RequestTrust::NotCompared,
        Texts::Held(request_texts(&[(SEEN_MS, planted), (SEEN_MS, planted)])),
    );
    let Main::Requests(pane) = shell.main_mut() else {
        panic!("not on the requests");
    };
    pane.firsts = vec![First {
        key: named(11, RequestTrust::NotCompared).key(),
        line: Some(MessageText::new(planted.to_owned())),
        read: true,
    }];
    let html = Run::at(shell).html();
    // The control: the row and the panel show it, three times in all.
    assert_eq!(html.matches(planted).count(), 3, "{html}");
    for (start, end) in [
        ("<button", "</button>"),
        ("<h1", "</h1>"),
        ("<h2", "</h2>"),
        ("role=\"status\"", "</div>"),
        ("title=\"", "\""),
        ("aria-label=\"", "\""),
    ] {
        for part in html.split(start).skip(1) {
            let part = part.split(end).next().unwrap_or_default();
            assert!(!part.contains(planted), "{start}: {part}");
        }
    }
}

#[test]
fn the_page_reads_the_first_line_of_a_row_and_the_messages_of_the_chosen_request() {
    let mut runtime = script(vec![named(11, RequestTrust::NotCompared)]);
    let texts = Ok(request_texts(&[(SEEN_MS, HELLO), (SEEN_MS, "Otra")]));
    runtime.request_texts.insert(key(11), texts);
    let mut start = open_with_two();
    start.requests.list = Some(request_list(vec![named(11, RequestTrust::NotCompared)]));
    let mut run = over(start, runtime);
    assert!(run.press(ShellControl::Requests));
    let html = run.html();
    let line = format!("<p class=\"request-first\"><bdi>{HELLO}</bdi></p>");
    assert!(html.contains(&line), "{html}");
    assert!(!html.contains("Otra"), "{html}");
    assert!(run.page.submit(&request_form(0), &[]));
    let html = run.html();
    assert!(panel_of(&html).contains("Otra"), "{html}");
    let many = english().words(one::MESSAGES_MANY, &Counted { count: 2 });
    assert!(html.contains(&many.to_string()), "{html}");
    let asked = ChatCall::RequestTexts(named(11, RequestTrust::NotCompared).key());
    let reads = run
        .chat
        .calls()
        .iter()
        .filter(|call| **call == asked)
        .count();
    assert_eq!(reads, 2, "one for the row and one for the panel");
}

#[test]
fn an_empty_list_speaks_of_new_requests_only_when_strangers_are_let_in() {
    for read in SETTINGS {
        let mut shell = page(vec![]);
        shell.strangers.read = read;
        let html = Run::at(shell).html();
        let said: Vec<_> = [list::EMPTY_TEXT, list::EMPTY_REFUSING, setting::NOT_READ]
            .into_iter()
            .filter(|key| html.contains(&escaped(&say(*key))))
            .collect();
        let expected = match read {
            Setting::NotRead => vec![],
            Setting::Known(false) => vec![list::EMPTY_TEXT],
            Setting::Known(true) => vec![list::EMPTY_REFUSING],
            Setting::Failed(_) => vec![setting::NOT_READ],
        };
        assert_eq!(said, expected, "{read:?}");
        assert!(html.contains(&say(list::EMPTY_TITLE)), "{read:?}");
    }
    // The foot of the page leads to the setting.
    let mut run = Run::at(page(vec![]));
    assert!(run.press(ShellControl::Strangers(StrangersPress::Open)));
    let html = run.html();
    assert!(html.contains(&say(setting::TITLE)), "{html}");
}

#[test]
fn an_accept_says_that_messages_are_in_the_chat_only_when_they_are() {
    let done = |texts, removed, not_kept| Accepted {
        no_reply: false,
        removed,
        texts,
        not_kept,
    };
    for (done, first) in [
        (done(2, 0, false), accept::ACCEPTED),
        (done(2, 2, false), accept::ACCEPTED_NO_TEXT),
        (done(0, 0, true), accept::ACCEPTED_NO_TEXT),
    ] {
        let html = Run::at(saying(Said::Accepted(done))).html();
        assert!(html.contains(&escaped(&say(first))), "{done:?}: {html}");
        let told = html.contains(&escaped(&say(one::NOT_KEPT)));
        assert_eq!(told, done.not_kept, "{done:?}: {html}");
    }
}

#[test]
fn delete_asks_first_then_deletes_that_request() {
    let mut run = over(chosen(RequestTrust::NotCompared), script(vec![]));
    assert!(run.press(ShellControl::RequestDelete));
    let html = run.html();
    assert!(html.contains(&escaped(&say(delete::BODY))), "{html}");
    let call = ChatCall::DeleteRequest(named(11, RequestTrust::NotCompared).key());
    assert!(!run.chat.calls().contains(&call));
    assert!(run.press(ShellControl::RequestConfirm));
    assert!(run.chat.calls().contains(&call));
    let html = run.html();
    assert!(html.contains(&say(delete::DELETED)), "{html}");
    assert!(!html.contains(NAME), "{html}");
}

/// Hands `run` a list read because of a message: `list`.
fn relist(run: &mut Run, list: RequestList) {
    run.apply(ShellEvent::Runtime(ChatEvent::RequestsChanged {
        from: None,
    }));
    let op = run.model().requests.loading.expect("a read runs");
    run.apply(ShellEvent::Port(PortAnswer::RequestsLoaded {
        op,
        answer: Ok(list),
    }));
}

#[test]
fn delete_all_leaves_the_requests_that_came_while_its_question_was_open() {
    let rows = vec![
        named(11, RequestTrust::NotCompared),
        request(12, None, SEEN_MS),
        request(13, None, SEEN_MS),
    ];
    let keys = rows.iter().map(RequestLine::key).collect();
    // One arrives, one is evicted, and a newer one of the first account comes.
    let third = request(14, Some("Lince"), SEEN_MS + 60_000);
    let newer = request(11, Some("Vega"), SEEN_MS + 60_000);
    let left = vec![third, newer];
    let runtime = ChatScript {
        delete_requests: Ok(counts(1, 0, 2)),
        ..script(left.clone())
    };
    let mut run = over(page(rows.clone()), runtime);
    assert!(run.press(ShellControl::RequestDeleteMany(DeleteManyPress::All)));
    assert!(run.html().contains("Delete 3 requests?"));
    relist(
        &mut run,
        request_list([left.clone(), vec![rows[1].clone()]].concat()),
    );
    assert!(run.html().contains("Delete 3 requests?"));
    assert!(run.press(ShellControl::RequestConfirm));
    let call = ChatCall::DeleteRequests(RequestSet::Listed(keys));
    assert!(run.chat.calls().contains(&call), "{:?}", run.chat.calls());
    assert_eq!(run.model().requests.rows(), left);
    let html = run.html();
    assert!(html.contains("1 request deleted."), "{html}");
    for name in ["Lince", "Vega"] {
        assert!(html.contains(&format!("<bdi>{name}</bdi>")), "{html}");
    }
}

/// What the page says after a deletion of many in each language: for one and for
/// many that were deleted, and for one and for many that were not.
const AFTER_MANY: [(Language, [&str; 4]); 2] = [
    (
        Language::ENGLISH,
        [
            "1 request deleted.",
            "3 requests deleted.",
            "1 could not be deleted",
            "3 could not be deleted",
        ],
    ),
    (
        Language::SPANISH,
        [
            "Se ha eliminado 1 solicitud.",
            "Se han eliminado 3 solicitudes.",
            "Queda 1 sin eliminar",
            "Quedan 3 sin eliminar",
        ],
    ),
];

#[test]
fn after_a_deletion_of_many_the_page_says_the_counts_of_the_answer_and_never_all() {
    for (language, words) in AFTER_MANY {
        for (done, told) in [
            (counts(1, 0, 0), vec![0]),
            (counts(3, 0, 0), vec![1]),
            (counts(1, 0, 2), vec![0]),
            (counts(1, 3, 0), vec![0, 3]),
            (counts(3, 1, 1), vec![1, 2]),
            (counts(0, 1, 0), vec![2]),
            (counts(0, 3, 1), vec![3]),
            (counts(0, 0, 3), vec![]),
        ] {
            let mut shell = asked(RequestTrust::NotCompared, |_| RequestAsk::DeletingMany {
                requests: sets(done.deleted + done.unreadable + done.gone)[0].clone(),
                op: Op::new(9),
            });
            let answer = PortAnswer::RequestsDeleted {
                op: Op::new(9),
                answer: Ok(done),
            };
            shell = after(shell, ShellEvent::Port(answer));
            let html = Run::speaking(shell, language).html();
            for (place, line) in words.iter().enumerate() {
                assert_eq!(
                    html.contains(line),
                    told.contains(&place),
                    "{done:?} {line}"
                );
            }
            let gone = english().in_language(language).plain(one::GONE_TITLE);
            assert_eq!(
                html.contains(&gone.to_string()),
                told.is_empty(),
                "{done:?}: {html}"
            );
            for all in ["All requests deleted", "todas las solicitudes"] {
                assert!(!html.contains(all), "{done:?}: {html}");
            }
        }
    }
}

/// The title and the body of a question about one request and about three.
type ForOneAndThree = [(&'static str, &'static str); 2];

/// The words of the two questions about many in each language: the title and the
/// body for one and for three, first of the list and then of what cannot be read.
const ABOUT_MANY: [(Language, [ForOneAndThree; 2]); 2] = [
    (
        Language::ENGLISH,
        [
            [
                (
                    "Delete 1 request?",
                    "This removes the request and what this device kept of it. We do not tell the \
                     person. They can write again, and a new request may appear. A request that \
                     arrives while you decide is not deleted.",
                ),
                (
                    "Delete 3 requests?",
                    "This removes the requests and what this device kept of them. We do not tell \
                     anyone. Those people can write again, and new requests may appear. A request \
                     that arrives while you decide is not deleted.",
                ),
            ],
            [
                (
                    "Delete 1 request that cannot be read?",
                    "You cannot see here who sent it. This removes the request and what this \
                     device kept of it. We do not tell the person. They can write again, and a new \
                     request may appear.",
                ),
                (
                    "Delete 3 requests that cannot be read?",
                    "You cannot see here who sent them. This removes the requests and what this \
                     device kept of them. We do not tell anyone. Those people can write again, and \
                     new requests may appear.",
                ),
            ],
        ],
    ),
    (
        Language::SPANISH,
        [
            [
                (
                    "¿Eliminar 1 solicitud?",
                    "Se borra la solicitud y lo que este dispositivo guardó de ella. No se lo \
                     decimos a la persona. Puede volver a escribir y es posible que aparezca una \
                     solicitud nueva. Una solicitud que llegue mientras decides no se elimina.",
                ),
                (
                    "¿Eliminar 3 solicitudes?",
                    "Se borran las solicitudes y lo que este dispositivo guardó de ellas. No se lo \
                     decimos a nadie. Esas personas pueden volver a escribir y es posible que \
                     aparezcan solicitudes nuevas. Una solicitud que llegue mientras decides no se \
                     elimina.",
                ),
            ],
            [
                (
                    "¿Eliminar 1 solicitud que no se puede leer?",
                    "Aquí no puedes ver quién la envió. Se borra la solicitud y lo que este \
                     dispositivo guardó de ella. No se lo decimos a la persona. Puede volver a \
                     escribir y es posible que aparezca una solicitud nueva.",
                ),
                (
                    "¿Eliminar 3 solicitudes que no se pueden leer?",
                    "Aquí no puedes ver quién las envió. Se borran las solicitudes y lo que este \
                     dispositivo guardó de ellas. No se lo decimos a nadie. Esas personas pueden \
                     volver a escribir y es posible que aparezcan solicitudes nuevas.",
                ),
            ],
        ],
    ),
];

#[test]
fn a_question_about_many_reads_its_number_and_its_body_and_names_nobody() {
    for (language, words) in ABOUT_MANY {
        for (place, count) in [1, 3].into_iter().enumerate() {
            for (requests, of_set) in sets(count).into_iter().zip(words) {
                let (title, body) = of_set[place];
                let shell = asked(RequestTrust::NotCompared, |_| RequestAsk::DeleteMany {
                    requests,
                    fault: None,
                });
                let html = Run::speaking(shell, language).html();
                let (_, dialog) = html.split_once("role=\"dialog\"").expect("a dialog");
                let (tag, inside) = dialog.split_once('>').expect("its tag");
                // A screen reader says the title and the body with the dialog.
                assert!(tag.contains("aria-labelledby=\"dialog-title\""), "{tag}");
                assert!(
                    tag.contains("aria-describedby=\"dialog-requests-body\""),
                    "{tag}"
                );
                assert!(inside.contains(&format!(">{title}</h2>")), "{inside}");
                let said = format!("<p id=\"dialog-requests-body\">{body}</p>");
                assert!(inside.contains(&said), "{inside}");
                assert!(!inside.contains(NAME), "{inside}");
                assert!(!inside.contains("who-box"), "{inside}");
                let cancel = button_of(&html, ShellControl::RequestCancel);
                assert!(cancel.contains("autofocus"), "{cancel}");
                let delete = english().in_language(language).plain(one::DELETE);
                let foot = inside.split_once("<footer").expect("the foot").1;
                assert!(foot.contains(&format!(">{delete}<")), "{foot}");
            }
        }
    }
}

#[test]
fn the_button_for_what_cannot_be_read_has_its_words_in_each_language() {
    for (language, label) in [
        (Language::ENGLISH, "Delete what cannot be read"),
        (Language::SPANISH, "Eliminar lo que no se puede leer"),
    ] {
        let html = Run::speaking(beside(page(vec![]), 1), language).html();
        assert!(html.contains(label), "{html}");
    }
}

#[test]
fn a_refused_deletion_stays_in_the_question_with_its_reason() {
    for &fault in REQUEST_DELETE_FAULTS {
        let runtime = ChatScript {
            delete_request: Err(fault),
            ..script(vec![named(11, RequestTrust::NotCompared)])
        };
        let mut run = over(chosen(RequestTrust::NotCompared), runtime);
        assert!(run.press(ShellControl::RequestDelete));
        assert!(run.press(ShellControl::RequestConfirm));
        let html = run.html();
        let (title, _) = notice_said(strings::delete_fault(fault));
        assert!(html.contains(&escaped(&title)), "{fault:?}: {html}");
        assert_eq!(
            html.contains("role=\"dialog\""),
            !matches!(
                fault,
                RequestDeleteFault::NotARequest | RequestDeleteFault::Accepted
            ),
            "{fault:?}"
        );
        assert!(!html.contains(&say(delete::DELETED)), "{fault:?}");
    }
}

#[test]
fn a_deletion_over_a_damaged_history_says_so_and_advises_no_restart() {
    let said = [
        (
            Language::ENGLISH,
            "Nothing was deleted.",
            "The history stored on this device could not be checked.",
            "start it again",
        ),
        (
            Language::SPANISH,
            "No se ha eliminado nada.",
            "No hemos podido comprobar el historial guardado en este dispositivo.",
            "vuelve a abrirlo",
        ),
    ];
    let trust = RequestTrust::NotCompared;
    for (language, title, text, restart) in said {
        for (fault, damaged) in [
            (RequestDeleteFault::HistoryUnreadable, true),
            // The control: another error of the store keeps its advice.
            (RequestDeleteFault::Store, false),
        ] {
            let fault = Some(fault);
            let one = asked(trust, |line| RequestAsk::Delete { line, fault });
            let many = asked(trust, |_| RequestAsk::DeleteMany {
                requests: sets(2)[0].clone(),
                fault,
            });
            for shell in [one, many] {
                let html = Run::speaking(shell, language).html();
                assert!(html.contains(title), "{fault:?}: {html}");
                assert_eq!(html.contains(text), damaged, "{fault:?}: {html}");
                assert_eq!(html.contains(restart), !damaged, "{fault:?}: {html}");
                let confirm = button_of(&html, ShellControl::RequestConfirm);
                assert_eq!(confirm.contains("disabled"), damaged, "{fault:?}");
            }
        }
    }
}

#[test]
fn cancel_comes_first_with_the_focus_and_a_call_that_runs_turns_the_button_off() {
    for (name, shell) in each_question() {
        let html = Run::at(shell).html();
        let place = |control: ShellControl| {
            let form = format!("form=\"{}\"", control.form().expect("a fixed form"));
            html.rfind(&form).expect("its button")
        };
        assert!(
            place(ShellControl::RequestCancel) < place(ShellControl::RequestConfirm),
            "{name}"
        );
        assert!(button_of(&html, ShellControl::RequestCancel).contains("autofocus"));
        let confirm = button_of(&html, ShellControl::RequestConfirm);
        assert!(!confirm.contains("autofocus"), "{name}: {confirm}");
        assert!(!confirm.contains("disabled"), "{name}: {confirm}");
    }
    let op = Op::new(9);
    let trust = RequestTrust::NotCompared;
    for shell in [
        asked(trust, |line| RequestAsk::Accepting { line, op }),
        asked(trust, |line| RequestAsk::Deleting { line, op }),
        asked(trust, |_| RequestAsk::DeletingMany {
            requests: sets(2)[0].clone(),
            op,
        }),
        asked(trust, |_| RequestAsk::DeletingMany {
            requests: sets(2)[1].clone(),
            op,
        }),
    ] {
        let html = Run::at(shell).html();
        assert!(button_of(&html, ShellControl::RequestConfirm).contains("disabled"));
    }
}

// ---- untrusted text and the page as a whole --------------------------------------

#[test]
fn the_name_of_a_sender_shows_a_payload_as_text_in_the_row_and_the_panel() {
    assert_stranger_name_shows_text(|text| {
        let line = request(11, Some(text), SEEN_MS);
        Run::at(page(vec![line])).html()
    });
    for trust in [RequestTrust::NotCompared, RequestTrust::KeysChanged] {
        assert_stranger_name_shows_text(|text| {
            let line = RequestLine {
                trust,
                ..request(11, Some(text), SEEN_MS)
            };
            let shell = pressed(page(vec![line]), UserEvent::RequestPressed(key(11)));
            Run::at(shell).html()
        });
    }
}

#[test]
fn a_name_is_never_in_a_button_a_title_or_a_sentence() {
    // The row and the panel, and the box of a question.
    let slots = [
        "<span class=\"request-name\"><bdi>",
        "<p class=\"who-name two-lines\"><bdi>",
    ];
    for (name, shell) in every_state() {
        let html = Run::at(shell).html();
        for (place, _) in html.match_indices(NAME) {
            assert!(
                slots.iter().any(|slot| html[..place].ends_with(slot)),
                "{name}: {html}"
            );
        }
    }
}

/// A row with too little room puts the chip and the time on a line of their
/// own. With no line break, or with words that ask for no room, the words
/// shrink to nothing and nobody sees who asks. A long date stays inside the
/// row, and the arrow stays on the line of the chip.
#[test]
fn a_row_breaks_into_lines_before_its_words_lose_their_room() {
    let sheet = sheet();
    for (selector, wanted) in [
        (".request-row", "flex-wrap: wrap"),
        (".request-row", "gap: 14px"),
        (".request-words", "flex: 1 1 130px"),
        (".request-meta", "max-width: calc(100% - 30px)"),
        (".request-meta", "margin-inline-end: 30px"),
        (".request-row > .icon", "margin-inline-start: -30px"),
    ] {
        let body = rule_body(&sheet, selector).unwrap_or_else(|| panic!("no rule {selector}"));
        let found = declarations(&body);
        assert!(
            found.iter().any(|declaration| declaration == wanted),
            "{selector} has no {wanted}: {found:?}"
        );
    }
}

#[test]
fn every_state_draws_ruled_classes_and_takes_nothing_from_outside() {
    let sheet = sheet();
    for (name, shell) in every_state() {
        let run = Run::at(shell);
        let html = run.html();
        assert_takes_nothing_from_outside(&html);
        assert_only_user_colours(&html);
        for class in classes_of(&html) {
            assert!(has_rule_for(&sheet, &class), "{name}: no rule for .{class}");
        }
        for kind in run.page.listener_kinds() {
            assert!(
                ["keydown", "submit", "toggle"].contains(&kind),
                "{name} hears {kind}"
            );
        }
    }
}

#[test]
fn no_form_is_on_the_page_twice() {
    for (name, shell) in every_state() {
        let html = Run::at(shell).html();
        let mut seen = std::collections::BTreeSet::new();
        for id in html
            .split("<form id=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
        {
            assert!(seen.insert(id.to_owned()), "{name}: {id} twice");
        }
    }
}

#[test]
fn the_add_flow_over_a_comparison_leaves_one_form_of_the_number() {
    let shell = pressed(
        comparing(Number::Shown(number()), Check::Typing),
        UserEvent::AddPressed,
    );
    let html = Run::at(shell).html();
    let form = format!("id=\"{}\"", FieldForm::Number.form());
    assert_eq!(html.matches(&form).count(), 0, "{html}");
}

#[test]
fn a_late_answer_after_the_page_was_left_draws_nothing() {
    let mut shell = pressed(chosen(RequestTrust::NotCompared), UserEvent::HomePressed);
    let answer = PortAnswer::RequestAccepted {
        op: Op::new(99),
        with: key(11),
        answer: Err(AcceptFault::Refused),
    };
    assert!(matches!(
        shell.apply(ShellEvent::Port(answer)),
        Outcome::Refused(_)
    ));
    let html = Run::at(shell).html();
    assert!(!html.contains(&say(accept::FAILED_TITLE)), "{html}");
}

#[test]
fn the_line_about_the_people_of_the_list_stands_only_over_a_request() {
    // The whole paragraph: the shorter text is the start of the longer one.
    let intros = [list::INTRO, list::INTRO_COMPARED]
        .map(|text| format!("<p class=\"requests-intro\">{}</p>", say(text)));
    let shown = |list: RequestList| {
        let html = Run::at(page_of(list)).html();
        intros.clone().map(|intro| html.contains(&intro))
    };
    // With none, and with none that can be read.
    assert_eq!(shown(request_list(vec![])), [false, false]);
    assert_eq!(shown(unreadable(vec![])), [false, false]);
    // Over one, with the words for a comparison only after one was made.
    let one = |trust| request_list(vec![named(11, trust)]);
    assert_eq!(shown(one(RequestTrust::NotCompared)), [true, false]);
    assert_eq!(shown(one(RequestTrust::Compared)), [false, true]);
}

#[test]
fn every_question_about_a_request_scrolls_inside_with_and_without_a_notice() {
    let full = asked(RequestTrust::NotCompared, |line| RequestAsk::Accept {
        line,
        fault: Some(AcceptFault::HistoryFull),
    });
    let mut questions = each_question();
    questions.push(("accept over a full history", full));
    for (name, shell) in questions {
        let html = Run::at(shell).html();
        assert!(html.contains("class=\"dialog scrolls\""), "{name}: {html}");
    }
}
