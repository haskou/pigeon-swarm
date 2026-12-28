// SPDX-License-Identifier: AGPL-3.0-only
//! The message requests: the list, the chosen request, the accept and the
//! deletion behind their confirmations, and the answers that come late.

use super::{moved, op, port, read_due, refused, reload, report, user};
use crate::model::shell::requests::may_accept;
use crate::model::shell::strings::requests as strings;
use crate::model::shell::{
    Check, Chosen, Full, Main, Number, Op, PortAnswer, Refusal, RequestAsk, RequestsPane, Said,
    Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{
    AcceptFault, Accepted, ChatEvent, ChatPage, ContactPage, Direction, ListFault, MessageText,
    NumberFault, RequestDeleteFault, RequestLine, RequestList, RequestSet, RequestTrust,
    RequestsDeleted, Trust, TypedNumber,
};
use crate::port::doubles::chat::{
    ACCEPT_FAULTS, REQUEST_DELETE_FAULTS, added, chat_row, contact, key, number, request,
    request_list, unreadable_list,
};
use crate::test_probes::english;

/// The first request: Marta (11), seen at 1000.
pub(super) fn marta() -> RequestLine {
    request(11, Some("Marta"), 1000)
}

/// The second request: no name (12), seen at 900.
pub(super) fn nobody() -> RequestLine {
    request(12, None, 900)
}

/// `line` with the trust `trust`.
pub(super) fn trusted(line: RequestLine, trust: RequestTrust) -> RequestLine {
    RequestLine { trust, ..line }
}

/// The operation of the read of the requests that runs.
#[track_caller]
pub(super) fn reading(shell: &Shell) -> Op {
    shell.requests.loading.expect("a read runs")
}

/// Answers the read that runs with `answer`.
#[track_caller]
pub(super) fn answered(shell: &mut Shell, answer: Result<RequestList, ListFault>) -> ShellEffect {
    let op = reading(shell);
    moved(shell, port(PortAnswer::RequestsLoaded { op, answer }))
}

/// An account that opened with the requests `rows`, on the home.
pub(super) fn holding(rows: Vec<RequestLine>) -> Shell {
    let mut shell = Shell::new();
    moved(&mut shell, port(PortAnswer::Started(Ok(report()))));
    answered(&mut shell, Ok(request_list(rows)));
    shell
}

/// The page of the requests `rows`.
pub(super) fn on_page(rows: Vec<RequestLine>) -> Shell {
    let mut shell = holding(rows);
    moved(&mut shell, user(UserEvent::RequestsPressed));
    read_due(&mut shell);
    shell
}

/// The page with Marta chosen, over the two requests; hers has `trust`.
pub(super) fn on_marta(trust: RequestTrust) -> Shell {
    let mut shell = on_page(vec![trusted(marta(), trust), nobody()]);
    moved(&mut shell, user(UserEvent::RequestPressed(key(11))));
    read_due(&mut shell);
    shell
}

/// `shell` after the press of `event`.
pub(super) fn after(mut shell: Shell, event: UserEvent) -> Shell {
    moved(&mut shell, user(event));
    shell
}

/// Each question of the requests, open over the page.
pub(super) fn each_question() -> Vec<(&'static str, Shell)> {
    let chosen = on_marta(RequestTrust::NotCompared);
    let mut beside = chosen.clone();
    beside.requests.list = Some(unreadable_list(vec![marta(), nobody()], 2, 2));
    vec![
        (
            "accept a request",
            after(chosen.clone(), UserEvent::RequestAcceptPressed),
        ),
        (
            "delete a request",
            after(chosen.clone(), UserEvent::RequestDeletePressed),
        ),
        (
            "delete all requests",
            after(chosen, UserEvent::RequestDeleteAllPressed),
        ),
        (
            "delete the requests that cannot be read",
            after(beside, UserEvent::RequestDeleteUnreadablePressed),
        ),
    ]
}

/// The pane of the page.
#[track_caller]
pub(super) fn pane(shell: &Shell) -> &RequestsPane {
    let Main::Requests(pane) = &shell.main else {
        panic!("not on the requests: {:?}", shell.main)
    };
    pane
}

/// The chosen request.
#[track_caller]
pub(super) fn chosen(shell: &Shell) -> &Chosen {
    pane(shell).chosen.as_ref().expect("a request is chosen")
}

/// Confirms the open question and gives the operation of its call.
#[track_caller]
pub(super) fn confirmed(shell: &mut Shell) -> Op {
    let effect = moved(shell, user(UserEvent::RequestConfirmed));
    let (ShellEffect::AcceptRequest { op, .. }
    | ShellEffect::DeleteRequest { op, .. }
    | ShellEffect::DeleteRequests { op, .. }) = effect
    else {
        panic!("no call: {effect:?}")
    };
    op
}

/// The accept of Marta running, and its operation.
pub(super) fn accepting() -> (Shell, Op) {
    let mut shell = after(
        on_marta(RequestTrust::NotCompared),
        UserEvent::RequestAcceptPressed,
    );
    let op = confirmed(&mut shell);
    (shell, op)
}

/// The deletion of Marta's request running, and its operation.
fn deleting() -> (Shell, Op) {
    let mut shell = after(
        on_marta(RequestTrust::NotCompared),
        UserEvent::RequestDeletePressed,
    );
    let op = confirmed(&mut shell);
    (shell, op)
}

/// The deletion of both requests of the list running, and its operation.
fn deleting_all() -> (Shell, Op) {
    let mut shell = after(
        on_page(vec![marta(), nobody()]),
        UserEvent::RequestDeleteAllPressed,
    );
    let op = confirmed(&mut shell);
    (shell, op)
}

/// An accept whose reply was not made and that deleted two messages.
pub(super) const DONE: Accepted = Accepted {
    no_reply: true,
    removed: 2,
    texts: 3,
    not_kept: false,
};

pub(super) fn accepted(op: Op, byte: u8, answer: Result<Accepted, AcceptFault>) -> ShellEvent {
    port(PortAnswer::RequestAccepted {
        op,
        with: key(byte),
        answer,
    })
}

fn deleted(op: Op, byte: u8, answer: Result<(), RequestDeleteFault>) -> ShellEvent {
    port(PortAnswer::RequestDeleted {
        op,
        with: key(byte),
        answer,
    })
}

fn many_deleted(op: Op, answer: Result<RequestsDeleted, RequestDeleteFault>) -> ShellEvent {
    port(PortAnswer::RequestsDeleted { op, answer })
}

/// What a deletion of many came to: the three counts.
const fn counts(deleted: usize, unreadable: usize, gone: usize) -> RequestsDeleted {
    RequestsDeleted {
        deleted,
        unreadable,
        gone,
    }
}

/// `shell` after a message made its runtime read the list, which is `list` now.
fn relisted(mut shell: Shell, list: RequestList) -> Shell {
    moved(&mut shell, changed());
    answered(&mut shell, Ok(list));
    shell
}

/// Confirms the open question about many and gives what its call is asked for.
#[track_caller]
fn confirmed_many(shell: &mut Shell) -> (Op, RequestSet) {
    let effect = moved(shell, user(UserEvent::RequestConfirmed));
    let ShellEffect::DeleteRequests { op, requests } = effect else {
        panic!("no deletion of many: {effect:?}");
    };
    (op, requests)
}

// ---- the list -------------------------------------------------------------

#[test]
fn an_account_that_opened_reads_its_requests_and_shows_how_many_wait() {
    let mut shell = Shell::new();
    assert_eq!(shell.requests.waiting(), None);
    let effect = moved(&mut shell, port(PortAnswer::Started(Ok(report()))));
    let op = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op });
    // Not known yet: the entry never says "None" before the list was read.
    assert_eq!(shell.requests.waiting(), None);
    answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    assert_eq!(shell.requests.waiting(), Some(2));
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn an_entry_says_none_only_when_the_store_holds_no_request() {
    assert_eq!(holding(vec![]).requests.waiting(), Some(0));
    let mut shell = holding(vec![]);
    moved(&mut shell, changed());
    answered(&mut shell, Ok(unreadable_list(vec![], 2, 1)));
    assert_eq!(shell.requests.waiting(), None);
    assert_eq!(shell.requests.unreadable(), 2);
}

#[test]
fn a_read_that_failed_keeps_the_list_and_can_be_tried_again() {
    let mut shell = on_page(vec![marta()]);
    moved(&mut shell, changed());
    assert_eq!(
        answered(&mut shell, Err(ListFault::Store)),
        ShellEffect::None
    );
    assert_eq!(shell.requests.fault, Some(ListFault::Store));
    assert_eq!(shell.requests.rows(), [marta()]);
    assert_eq!(shell.requests.waiting(), None);
    let effect = moved(&mut shell, user(UserEvent::RequestsRetryPressed));
    let op = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op });
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestsRetryPressed)),
        Refusal::Busy
    );
    answered(&mut shell, Ok(request_list(vec![marta()])));
    assert_eq!(shell.requests.fault, None);
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestsRetryPressed)),
        Refusal::Unexpected
    );
}

/// The runtime says that the requests may have changed.
pub(super) fn changed() -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::RequestsChanged { from: None })
}

#[test]
fn a_change_during_a_read_shows_its_answer_and_reads_once_more() {
    let mut shell = holding(vec![]);
    moved(&mut shell, changed());
    let first = reading(&shell);
    for _ in 0..3 {
        assert_eq!(moved(&mut shell, changed()), ShellEffect::None);
    }
    let effect = answered(&mut shell, Ok(request_list(vec![marta()])));
    let second = reading(&shell);
    assert_ne!(first, second);
    assert_eq!(effect, ShellEffect::LoadRequests { op: second });
    assert_eq!(shell.requests.rows(), [marta()]);
    answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    assert_eq!(shell.requests.rows().len(), 2);
    assert_eq!(shell.requests.loading, None);
    // The answer of the older read never replaces the newer one.
    let late = PortAnswer::RequestsLoaded {
        op: first,
        answer: Ok(request_list(vec![])),
    };
    assert_eq!(refused(&mut shell, port(late)), Refusal::Unexpected);
    assert_eq!(shell.requests.rows().len(), 2);
}

#[test]
fn a_read_overtaken_by_messages_again_and_again_still_shows_the_list_and_its_actions() {
    let mut shell = Shell::new();
    moved(&mut shell, port(PortAnswer::Started(Ok(report()))));
    for round in 0..10 {
        moved(&mut shell, changed());
        let effect = answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
        let op = reading(&shell);
        assert_eq!(effect, ShellEffect::LoadRequests { op }, "round {round}");
        assert_eq!(shell.requests.rows(), [marta(), nobody()], "round {round}");
    }
    moved(&mut shell, user(UserEvent::RequestsPressed));
    // The messages overtake the list once more, and those of the request are read.
    answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    moved(&mut shell, user(UserEvent::RequestPressed(key(11))));
    read_due(&mut shell);
    for event in [
        UserEvent::RequestAcceptPressed,
        UserEvent::RequestDeletePressed,
        UserEvent::RequestDeleteAllPressed,
    ] {
        assert!(after(shell.clone(), event).request_ask.is_some());
    }
}

#[test]
fn an_act_of_this_app_during_a_read_drops_its_answer_so_no_row_comes_back() {
    let (mut shell, op) = accepting();
    moved(&mut shell, changed());
    moved(&mut shell, accepted(op, 11, Ok(Accepted::default())));
    // A message after the act does not make the older answer good.
    moved(&mut shell, changed());
    let effect = answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    let op = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op });
    assert_eq!(shell.requests.rows(), [nobody()]);
    // The same for a contact added by its handle or card.
    let mut shell = on_page(vec![marta(), nobody()]);
    moved(&mut shell, changed());
    let added = PortAnswer::Added {
        op: super::op(99),
        answer: Ok(added(11, "Marta").into()),
    };
    moved(&mut shell, port(added));
    let effect = answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    let op = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op });
    assert_eq!(shell.requests.rows(), [nobody()]);
    // The same for a deletion of many that ended after nobody waited for it.
    let mut shell = on_page(vec![marta(), nobody()]);
    moved(&mut shell, changed());
    moved(&mut shell, many_deleted(super::op(99), Ok(counts(2, 0, 0))));
    answered(&mut shell, Ok(request_list(vec![nobody()])));
    assert_eq!(shell.requests.rows(), [marta(), nobody()]);
    answered(&mut shell, Ok(request_list(vec![])));
    assert_eq!(shell.requests.rows(), []);
}

#[test]
fn the_new_contact_is_read_although_messages_overtake_the_requests() {
    let (mut shell, op) = accepting();
    moved(&mut shell, accepted(op, 11, Ok(Accepted::default())));
    moved(&mut shell, changed());
    let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
    assert_eq!(effect, reload(&shell));
    // The requests that a message overtook are read after the contacts.
    let page = ContactPage {
        rows: vec![contact(11, "Marta")],
        unreadable: 0,
        more: None,
    };
    let effect = moved(&mut shell, port(PortAnswer::ContactsLoaded(Ok(page))));
    let op = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op });
    assert!(shell.holds(key(11)));
    // The chats are read last, once nothing else is asked for.
    let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    assert_eq!(shell.requests.loading, None);
}

#[test]
fn a_new_request_changes_the_list_and_moves_no_page() {
    for start in [
        holding(vec![nobody()]),
        after(holding(vec![nobody()]), UserEvent::ContactPressed(key(1))),
        on_page(vec![nobody()]),
    ] {
        let mut shell = start.clone();
        moved(&mut shell, changed());
        answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
        // The page of the requests reads the first line of the new row.
        read_due(&mut shell);
        shell.change_pane(|pane| pane.firsts.retain(|first| first.key != marta().key()));
        assert_eq!(shell.main, start.main);
        assert_eq!(shell.contacts, start.contacts);
        assert_eq!(shell.unnamed, start.unnamed);
        assert_eq!(shell.requests.waiting(), Some(2));
    }
}

#[test]
fn a_change_before_the_account_is_open_is_refused() {
    let mut shell = Shell::new();
    assert_eq!(refused(&mut shell, changed()), Refusal::Unexpected);
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestsPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn a_list_that_still_holds_a_contact_is_read_again() {
    let mut shell = holding(vec![marta()]);
    shell.contacts.loading = true;
    let page = |byte| ContactPage {
        rows: vec![contact(byte, "x")],
        unreadable: 0,
        more: None,
    };
    // The control: a contact that is no request reads no requests, only the chats.
    let mut other = shell.clone();
    let effect = moved(&mut other, port(PortAnswer::ContactsLoaded(Ok(page(2)))));
    assert_eq!(effect, ShellEffect::LoadChats { keep: 0 });
    let effect = moved(&mut shell, port(PortAnswer::ContactsLoaded(Ok(page(11)))));
    let op = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op });
}

// ---- the chosen request -----------------------------------------------------

#[test]
fn a_row_opens_its_request_with_nothing_compared_and_reads_its_messages() {
    let mut shell = on_page(vec![marta(), nobody()]);
    let effect = moved(&mut shell, user(UserEvent::RequestPressed(key(12))));
    let request = nobody().key();
    assert!(
        matches!(effect, ShellEffect::LoadRequestTexts { request: asked, .. } if asked == request),
        "{effect:?}"
    );
    let request = chosen(&shell);
    assert_eq!(request.line, nobody());
    assert_eq!(request.number, Number::Hidden);
    assert_eq!(request.check, Check::Idle);
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestPressed(key(99)))),
        Refusal::Unexpected
    );
}

#[test]
fn a_press_on_a_request_away_from_the_page_is_refused() {
    let mut shell = holding(vec![marta()]);
    for event in [
        UserEvent::RequestPressed(key(11)),
        UserEvent::RequestAcceptPressed,
        UserEvent::RequestDeletePressed,
        UserEvent::RequestDeleteAllPressed,
        UserEvent::RequestDeleteUnreadablePressed,
        UserEvent::RequestConfirmed,
        UserEvent::RequestCancelled,
    ] {
        assert_eq!(refused(&mut shell, user(event)), Refusal::Unexpected);
    }
}

#[test]
fn the_chosen_request_that_left_the_list_says_so_and_no_other_takes_its_place() {
    let left = |rows| {
        let mut shell = on_marta(RequestTrust::NotCompared);
        moved(&mut shell, changed());
        answered(&mut shell, Ok(request_list(rows)));
        shell
    };
    let shell = left(vec![nobody()]);
    assert_eq!(pane(&shell).chosen, None);
    assert_eq!(pane(&shell).said, Some(Said::Gone));
    // The control: still in the list, it stays.
    let shell = left(vec![nobody(), marta()]);
    assert_eq!(chosen(&shell).line, marta());
    assert_eq!(pane(&shell).said, None);
}

#[test]
fn a_new_request_of_the_same_account_does_not_take_the_place_of_the_old_one() {
    let mut shell = on_marta(RequestTrust::NotCompared);
    moved(&mut shell, changed());
    let again = request(11, Some("Marta"), 2000);
    answered(&mut shell, Ok(request_list(vec![again])));
    assert_eq!(pane(&shell).chosen, None);
    assert_eq!(pane(&shell).said, Some(Said::Gone));
}

#[test]
fn an_open_question_keeps_its_request_when_the_list_drops_it() {
    for (name, mut shell) in each_question().into_iter().take(2) {
        let before = shell.request_ask.clone();
        moved(&mut shell, changed());
        answered(&mut shell, Ok(request_list(vec![nobody()])));
        assert_eq!(shell.request_ask, before, "{name}");
        assert_eq!(chosen(&shell).line, marta(), "{name}");
        // Once it closes, the page says that the request left.
        moved(&mut shell, user(UserEvent::RequestCancelled));
        assert_eq!(pane(&shell).chosen, None, "{name}");
        assert_eq!(pane(&shell).said, Some(Said::Gone), "{name}");
    }
}

#[test]
fn an_open_question_about_a_request_keeps_its_name_and_takes_the_trust_of_the_list() {
    for (name, mut shell) in each_question().into_iter().take(2) {
        let renamed = RequestLine {
            trust: RequestTrust::KeysChanged,
            ..request(11, Some("Ada"), 1000)
        };
        moved(&mut shell, changed());
        answered(&mut shell, Ok(request_list(vec![renamed.clone()])));
        let Some(RequestAsk::Accept { line, .. } | RequestAsk::Delete { line, .. }) =
            &shell.request_ask
        else {
            panic!("{name}: {:?}", shell.request_ask);
        };
        assert_eq!(*line, trusted(marta(), RequestTrust::KeysChanged), "{name}");
        // The row and the panel show the new name.
        assert_eq!(chosen(&shell).line, renamed, "{name}");
    }
}

#[test]
fn an_open_question_closes_when_a_newer_request_of_the_account_took_its_place() {
    let newer = || request(11, Some("Marta"), 2000);
    for (name, shell) in each_question().into_iter().take(2) {
        let landed = |line| {
            let mut shell = shell.clone();
            moved(&mut shell, changed());
            answered(&mut shell, Ok(request_list(vec![line, nobody()])));
            shell
        };
        let mut shell = landed(newer());
        assert_eq!(shell.request_ask, None, "{name}");
        assert_eq!(pane(&shell).chosen, None, "{name}");
        assert_eq!(pane(&shell).said, Some(Said::Gone), "{name}");
        let refusal = refused(&mut shell, user(UserEvent::RequestConfirmed));
        assert_eq!(refusal, Refusal::Unexpected, "{name}");
        // The control: the same request, it stays open.
        assert!(landed(marta()).request_ask.is_some(), "{name}");
    }
    // A call that runs keeps its request; its refusal opens no question about the old one.
    let (mut shell, op) = accepting();
    moved(&mut shell, changed());
    answered(&mut shell, Ok(request_list(vec![newer(), nobody()])));
    assert!(shell.request_ask.is_some());
    moved(&mut shell, accepted(op, 11, Err(AcceptFault::Unreachable)));
    assert_eq!(shell.request_ask, None);
    assert_eq!(pane(&shell).said, Some(Said::Gone));
    let (mut shell, op) = deleting();
    moved(&mut shell, changed());
    answered(&mut shell, Ok(request_list(vec![newer(), nobody()])));
    moved(&mut shell, deleted(op, 11, Err(RequestDeleteFault::Store)));
    assert_eq!(shell.request_ask, None);
    assert_eq!(pane(&shell).said, Some(Said::Gone));
}

#[test]
fn a_question_about_many_closes_when_none_of_its_requests_is_left() {
    let open = |event| after(on_page(vec![marta(), nobody()]), event);
    let gone = |shell: &Shell| {
        assert_eq!(shell.request_ask, None);
        assert_eq!(pane(shell).said, Some(Said::Gone));
    };
    let all = open(UserEvent::RequestDeleteAllPressed);
    gone(&relisted(all.clone(), request_list(vec![])));
    // A newer request of the same account is another one.
    let newer = request(11, Some("Marta"), 2000);
    gone(&relisted(all.clone(), request_list(vec![newer])));
    // The control: one of them is left.
    let left = relisted(all.clone(), request_list(vec![marta()]));
    assert_eq!(left.request_ask, all.request_ask);

    let mut beside = on_page(vec![marta()]);
    beside = relisted(beside, unreadable_list(vec![marta()], 2, 1));
    let asked = after(beside, UserEvent::RequestDeleteUnreadablePressed);
    gone(&relisted(
        asked.clone(),
        unreadable_list(vec![marta()], 1, 0),
    ));
    let left = relisted(asked.clone(), unreadable_list(vec![marta()], 2, 1));
    assert_eq!(left.request_ask, asked.request_ask);
}

#[test]
fn a_question_about_many_with_nothing_to_delete_is_refused() {
    let mut shell = on_page(vec![]);
    for list in [request_list(vec![]), unreadable_list(vec![], 3, 0)] {
        shell.requests.list = Some(list);
        for event in [
            UserEvent::RequestDeleteAllPressed,
            UserEvent::RequestDeleteUnreadablePressed,
        ] {
            assert_eq!(refused(&mut shell, user(event)), Refusal::Unexpected);
        }
    }
}

// ---- the comparison and the accept ------------------------------------------

/// The page with Marta's changed keys and the comparison `check` running.
pub(super) fn comparing() -> (Shell, Op) {
    let mut shell = on_marta(RequestTrust::KeysChanged);
    let effect = moved(&mut shell, user(UserEvent::ComparePressed));
    let ShellEffect::LoadNumber { op, account } = effect else {
        panic!("no number is read: {effect:?}");
    };
    assert_eq!(account, key(11));
    moved(
        &mut shell,
        port(PortAnswer::NumberLoaded {
            op,
            account,
            answer: Ok(number()),
        }),
    );
    assert_eq!(chosen(&shell).number, Number::Shown(number()));
    let typed = TypedNumber::new("12345".to_owned());
    let effect = moved(&mut shell, user(UserEvent::NumberSubmitted(typed)));
    let ShellEffect::Verify { op, account, .. } = effect else {
        panic!("nothing is compared: {effect:?}");
    };
    assert_eq!(account, key(11));
    (shell, op)
}

pub(super) fn verified(op: Op, byte: u8, answer: Result<Trust, NumberFault>) -> ShellEvent {
    port(PortAnswer::Verified {
        op,
        account: key(byte),
        answer,
    })
}

#[test]
fn an_accept_with_changed_keys_is_refused_at_button_and_confirm() {
    let mut shell = on_marta(RequestTrust::KeysChanged);
    assert!(!chosen(&shell).may_accept());
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestAcceptPressed)),
        Refusal::Paused
    );
    // The keys change while the question is open: the confirm refuses too.
    let mut shell = after(
        on_marta(RequestTrust::NotCompared),
        UserEvent::RequestAcceptPressed,
    );
    moved(&mut shell, changed());
    let changed = trusted(marta(), RequestTrust::KeysChanged);
    answered(&mut shell, Ok(request_list(vec![changed])));
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestConfirmed)),
        Refusal::Paused
    );
    // The control: after a match that the library stored, it goes.
    let (mut shell, op) = comparing();
    moved(&mut shell, verified(op, 11, Ok(Trust::Verified)));
    assert_eq!(chosen(&shell).line.trust, RequestTrust::Compared);
    assert_eq!(chosen(&shell).check, Check::Done);
    moved(&mut shell, user(UserEvent::RequestAcceptPressed));
    let op = confirmed(&mut shell);
    assert!(matches!(
        &shell.request_ask,
        Some(RequestAsk::Accepting { line, op: asked })
            if *asked == op && line.account == key(11)
    ));
}

#[test]
fn a_number_is_compared_only_when_the_keys_changed() {
    for trust in [RequestTrust::NotCompared, RequestTrust::Compared] {
        let mut shell = on_marta(trust);
        assert_eq!(
            refused(&mut shell, user(UserEvent::ComparePressed)),
            Refusal::Unexpected,
            "{trust:?}"
        );
    }
}

#[test]
fn a_match_reads_the_list_again_and_stays_compared_for_what_the_list_says() {
    let (mut shell, op) = comparing();
    let effect = moved(&mut shell, verified(op, 11, Ok(Trust::Verified)));
    let read = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op: read });
    let list = vec![trusted(marta(), RequestTrust::Compared), nobody()];
    answered(&mut shell, Ok(request_list(list.clone())));
    assert_eq!(chosen(&shell).check, Check::Done);
    assert!(shell.requests.any_compared());
    // Another start of the app reads the same trust: the words are the same.
    let restarted = after(on_page(list), UserEvent::RequestPressed(key(11)));
    assert_eq!(chosen(&restarted).line, chosen(&shell).line);
}

#[test]
fn a_refused_number_leaves_the_keys_changed_and_the_accept_off() {
    for fault in [
        NumberFault::Mismatch,
        NumberFault::Closed,
        NumberFault::Unclassified,
    ] {
        let (mut shell, op) = comparing();
        assert_eq!(
            moved(&mut shell, verified(op, 11, Err(fault))),
            ShellEffect::None,
            "{fault:?}"
        );
        assert_eq!(chosen(&shell).check, Check::Refused(fault), "{fault:?}");
        assert!(!chosen(&shell).may_accept(), "{fault:?}");
    }
    for fault in [NumberFault::Retry, NumberFault::NotChanged] {
        let (mut shell, op) = comparing();
        let effect = moved(&mut shell, verified(op, 11, Err(fault)));
        let op = reading(&shell);
        assert_eq!(effect, ShellEffect::LoadRequests { op }, "{fault:?}");
        assert_eq!(chosen(&shell).number, Number::Hidden, "{fault:?}");
        assert!(!chosen(&shell).may_accept(), "{fault:?}");
    }
    let (mut shell, op) = comparing();
    moved(&mut shell, verified(op, 11, Err(NumberFault::NotAContact)));
    assert_eq!(pane(&shell).said, Some(Said::Gone));
}

#[test]
fn any_press_ends_what_a_match_says_and_leaves_what_is_stored() {
    for press in [
        UserEvent::AddPressed,
        UserEvent::SettingsPressed,
        UserEvent::RequestDeletePressed,
        UserEvent::RequestPressed(key(11)),
    ] {
        let (mut shell, op) = comparing();
        moved(&mut shell, verified(op, 11, Ok(Trust::Verified)));
        assert_eq!(chosen(&shell).check, Check::Done, "{press:?}");
        moved(&mut shell, user(press.clone()));
        assert_eq!(chosen(&shell).check, Check::Idle, "{press:?}");
        assert_eq!(chosen(&shell).line.trust, RequestTrust::Compared);
        assert!(chosen(&shell).may_accept(), "{press:?}");
    }
}

#[test]
fn a_comparison_answered_with_changed_keys_is_not_ended_when_the_list_says_compared() {
    let (mut shell, op) = comparing();
    moved(&mut shell, verified(op, 11, Ok(Trust::KeysChangedVerified)));
    assert_eq!(chosen(&shell).line.trust, RequestTrust::KeysChanged);
    assert_eq!(chosen(&shell).check, Check::Idle);
    let compared = trusted(marta(), RequestTrust::Compared);
    answered(&mut shell, Ok(request_list(vec![compared])));
    assert_eq!(chosen(&shell).line.trust, RequestTrust::Compared);
    assert_eq!(chosen(&shell).check, Check::Idle);
}

#[test]
fn keys_that_change_again_after_a_match_drop_the_match() {
    let (mut shell, op) = comparing();
    moved(&mut shell, verified(op, 11, Ok(Trust::Verified)));
    let changed = trusted(marta(), RequestTrust::KeysChanged);
    answered(&mut shell, Ok(request_list(vec![changed])));
    assert_eq!(chosen(&shell).check, Check::Idle);
    assert_eq!(chosen(&shell).number, Number::Hidden);
    assert!(!chosen(&shell).may_accept());
}

#[test]
fn an_accept_asks_first_and_names_its_request() {
    let mut shell = on_marta(RequestTrust::NotCompared);
    let effect = moved(&mut shell, user(UserEvent::RequestAcceptPressed));
    assert_eq!(effect, ShellEffect::None);
    let line = marta();
    assert_eq!(
        shell.request_ask,
        Some(RequestAsk::Accept { line, fault: None })
    );
    let effect = moved(&mut shell, user(UserEvent::RequestConfirmed));
    assert!(
        matches!(effect, ShellEffect::AcceptRequest { request, .. } if request == marta().key())
    );
}

#[test]
fn cancel_calls_nothing_and_a_call_that_runs_is_neither_repeated_nor_cancelled() {
    for (name, mut shell) in each_question() {
        let mut cancelled = shell.clone();
        let effect = moved(&mut cancelled, user(UserEvent::RequestCancelled));
        assert_eq!(effect, ShellEffect::None, "{name}");
        assert_eq!(cancelled.request_ask, None, "{name}");
        assert_eq!(cancelled.requests, shell.requests, "{name}");
        confirmed(&mut shell);
        for event in [UserEvent::RequestConfirmed, UserEvent::RequestCancelled] {
            assert_eq!(refused(&mut shell, user(event)), Refusal::Busy, "{name}");
        }
    }
}

#[test]
fn an_accept_that_worked_drops_the_row_and_reads_the_requests_and_then_the_contacts() {
    let (mut shell, op) = accepting();
    let effect = moved(&mut shell, accepted(op, 11, Ok(DONE)));
    let read = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op: read });
    assert_eq!(shell.request_ask, None);
    assert_eq!(pane(&shell).chosen, None);
    assert_eq!(pane(&shell).said, Some(Said::Accepted(DONE)));
    assert_eq!(shell.requests.rows(), [nobody()]);
    let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
    assert_eq!(effect, reload(&shell));
    assert_eq!(pane(&shell).said, Some(Said::Accepted(DONE)));
    // The next choice clears the line.
    moved(&mut shell, user(UserEvent::RequestPressed(key(12))));
    assert_eq!(pane(&shell).said, None);
}

#[test]
fn a_new_contact_of_a_request_comes_under_the_chats_and_the_chats_are_read_after_it() {
    let (mut shell, op) = accepting();
    let ada = contact(1, "Ada");
    shell.chats.rows = vec![chat_row(ada.clone(), Direction::Received, "Hi", 5)];
    moved(&mut shell, accepted(op, 11, Ok(Accepted::default())));
    // A message of a chat does not wait for the requests that are read.
    let received = ShellEvent::Runtime(ChatEvent::Received { from: key(1) });
    let read_all = ShellEffect::LoadChats { keep: usize::MAX };
    assert_eq!(moved(&mut shell, received), read_all);
    let answer = Ok(ChatPage {
        rows: shell.chats.rows.clone(),
        ..ChatPage::default()
    });
    let answer = ShellEvent::Port(PortAnswer::ChatsLoaded(answer));
    assert_eq!(moved(&mut shell, answer), ShellEffect::None);
    let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
    assert_eq!(effect, reload(&shell));
    let answer = Ok(ContactPage {
        rows: vec![ada, contact(11, "Marta")],
        ..ContactPage::default()
    });
    let answer = ShellEvent::Port(PortAnswer::ContactsLoaded(answer));
    assert_eq!(moved(&mut shell, answer), read_all);
    let names: Vec<_> = shell
        .column()
        .rows
        .iter()
        .map(|row| row.contact.name.text().to_owned())
        .collect();
    assert_eq!(names, ["Ada", "Marta"]);
}

#[test]
fn a_refused_accept_stays_in_the_question_and_reads_the_list_again() {
    for &fault in ACCEPT_FAULTS {
        let (mut shell, op) = accepting();
        let effect = moved(&mut shell, accepted(op, 11, Err(fault)));
        let read = reading(&shell);
        assert_eq!(effect, ShellEffect::LoadRequests { op: read }, "{fault:?}");
        assert_eq!(shell.requests.rows().len(), 2, "{fault:?}");
        if fault == AcceptFault::Gone {
            assert_eq!(shell.request_ask, None);
            assert_eq!(pane(&shell).said, Some(Said::Gone));
            continue;
        }
        if fault == AcceptFault::HistoryFull {
            // Said on the page of the request, with the two ways to make room.
            assert_eq!(shell.request_ask, None);
            assert_eq!(pane(&shell).full_notice(), Some(Full::Accept));
            continue;
        }
        let line = marta();
        let ask = RequestAsk::Accept {
            line,
            fault: Some(fault),
        };
        assert_eq!(shell.request_ask, Some(ask), "{fault:?}");
        assert_eq!(pane(&shell).said, None, "{fault:?}");
        let again = shell.apply(user(UserEvent::RequestConfirmed));
        assert_eq!(
            matches!(
                again,
                crate::model::shell::Outcome::Moved(ShellEffect::AcceptRequest { .. })
            ),
            may_accept(RequestTrust::NotCompared, Some(fault)),
            "{fault:?}"
        );
    }
}

#[test]
fn a_request_whose_messages_cannot_be_read_can_only_be_deleted() {
    let (mut shell, op) = accepting();
    moved(&mut shell, accepted(op, 11, Err(AcceptFault::Unreadable)));
    moved(&mut shell, user(UserEvent::RequestCancelled));
    assert!(!chosen(&shell).may_accept());
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestAcceptPressed)),
        Refusal::Paused
    );
    // The list that is read again says nothing about it: the accept stays off.
    answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    assert!(!chosen(&shell).may_accept());
    moved(&mut shell, user(UserEvent::RequestDeletePressed));
    assert!(matches!(shell.request_ask, Some(RequestAsk::Delete { .. })));
    // The control: another refusal leaves the accept on.
    let (mut shell, op) = accepting();
    moved(&mut shell, accepted(op, 11, Err(AcceptFault::Unreachable)));
    moved(&mut shell, user(UserEvent::RequestCancelled));
    assert!(chosen(&shell).may_accept());
}

// ---- the deletion -----------------------------------------------------------

#[test]
fn a_deletion_that_worked_drops_its_row_and_reads_the_requests_alone() {
    let (mut shell, op) = deleting();
    let effect = moved(&mut shell, deleted(op, 11, Ok(())));
    let read = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op: read });
    assert_eq!(shell.requests.rows(), [nobody()]);
    assert_eq!(pane(&shell).said, Some(Said::Deleted));
    let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
    assert_eq!(effect, ShellEffect::None);
}

#[test]
fn a_deletion_of_a_request_that_is_none_any_more_says_so_and_never_deleted() {
    for (fault, contacts) in [
        (RequestDeleteFault::NotARequest, false),
        (RequestDeleteFault::Accepted, true),
    ] {
        let (mut shell, op) = deleting();
        moved(&mut shell, deleted(op, 11, Err(fault)));
        assert_eq!(shell.request_ask, None, "{fault:?}");
        assert_eq!(pane(&shell).said, Some(Said::Gone), "{fault:?}");
        let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
        // An account accepted elsewhere is a contact: the contacts are read too.
        assert_eq!(effect == reload(&shell), contacts, "{fault:?}");
    }
}

#[test]
fn a_refused_deletion_stays_in_the_question_with_its_reason() {
    for (fault, again) in [
        (RequestDeleteFault::Unreadable, false),
        (RequestDeleteFault::HistoryUnreadable, false),
        (RequestDeleteFault::Store, true),
        (RequestDeleteFault::Closed, false),
        (RequestDeleteFault::Unclassified, true),
    ] {
        let (mut one, op) = deleting();
        moved(&mut one, deleted(op, 11, Err(fault)));
        let line = marta();
        let ask = RequestAsk::Delete {
            line,
            fault: Some(fault),
        };
        assert_eq!(one.request_ask, Some(ask), "{fault:?}");
        let (mut all, op) = deleting_all();
        moved(&mut all, many_deleted(op, Err(fault)));
        let ask = RequestAsk::DeleteMany {
            requests: RequestSet::Listed(vec![marta().key(), nobody().key()]),
            fault: Some(fault),
        };
        assert_eq!(all.request_ask, Some(ask), "{fault:?}");
        for mut shell in [one, all] {
            assert_eq!(shell.requests.rows().len(), 2, "{fault:?}");
            if again {
                confirmed(&mut shell);
            } else {
                let refusal = refused(&mut shell, user(UserEvent::RequestConfirmed));
                assert_eq!(refusal, Refusal::Unexpected, "{fault:?}");
            }
        }
    }
}

#[test]
fn delete_all_deletes_the_requests_of_its_question_whatever_the_list_shows_by_then() {
    let evicted = request(13, Some("Cy"), 800);
    let rows = vec![marta(), nobody(), evicted.clone()];
    let of_the_press = RequestSet::Listed(rows.iter().map(RequestLine::key).collect());
    let shell = after(on_page(rows), UserEvent::RequestDeleteAllPressed);
    let question = shell.request_ask.clone();
    // One arrives, one is evicted, and a newer one of Marta takes the place of hers.
    let newer = request(11, Some("Marta"), 2000);
    let third = request(14, Some("Dee"), 2100);
    let later = vec![third.clone(), newer.clone(), nobody()];
    let mut shell = relisted(shell, request_list(later));
    assert_eq!(shell.request_ask, question);
    let (op, requests) = confirmed_many(&mut shell);
    assert_eq!(requests, of_the_press);
    assert_eq!(requests.count(), 3);
    // Before the list is read again: the new ones stay.
    let effect = moved(&mut shell, many_deleted(op, Ok(counts(1, 0, 2))));
    let left = [third, newer];
    assert_eq!(shell.requests.rows(), left);
    let read = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op: read });
    answered(&mut shell, Ok(request_list(left.to_vec())));
    assert_eq!(shell.requests.rows(), left);
    assert_eq!(pane(&shell).said, Some(Said::DeletedMany(counts(1, 0, 2))));
}

#[test]
fn what_cannot_be_read_is_deleted_by_a_question_of_its_own() {
    for rows in [vec![], vec![marta(), nobody()]] {
        for deletable in [1, 2] {
            let list = unreadable_list(rows.clone(), 3, deletable);
            let keys = RequestSet::Unreadable(list.deletable.clone());
            let shell = relisted(on_page(rows.clone()), list);
            let mut shell = after(shell, UserEvent::RequestDeleteUnreadablePressed);
            let (op, requests) = confirmed_many(&mut shell);
            assert_eq!(requests, keys);
            assert_eq!(requests.count(), deletable);
            moved(&mut shell, many_deleted(op, Ok(counts(deletable, 0, 0))));
            // No row of the list went, and nothing that is left can be deleted.
            assert_eq!(shell.requests.rows(), rows);
            assert_eq!(shell.requests.deletable(), []);
            assert_eq!(shell.requests.unreadable(), 3 - deletable);
        }
    }
}

#[test]
fn delete_all_takes_nothing_of_what_cannot_be_read() {
    let list = unreadable_list(vec![marta(), nobody()], 2, 1);
    let keys = list.deletable.clone();
    let shell = relisted(on_page(vec![marta()]), list);
    let mut shell = after(shell, UserEvent::RequestDeleteAllPressed);
    let (op, requests) = confirmed_many(&mut shell);
    assert_eq!(
        requests,
        RequestSet::Listed(vec![marta().key(), nobody().key()])
    );
    moved(&mut shell, many_deleted(op, Ok(counts(2, 0, 0))));
    assert_eq!(shell.requests.rows(), []);
    assert_eq!(shell.requests.deletable(), keys);
    assert_eq!(shell.requests.unreadable(), 2);
}

#[test]
fn a_list_read_while_the_question_is_open_leaves_its_keys_of_what_cannot_be_read() {
    let list = unreadable_list(vec![marta()], 2, 2);
    let keys = RequestSet::Unreadable(list.deletable.clone());
    let shell = relisted(on_page(vec![marta()]), list);
    let shell = after(shell, UserEvent::RequestDeleteUnreadablePressed);
    let mut shell = relisted(shell, unreadable_list(vec![marta()], 3, 3));
    let (op, requests) = confirmed_many(&mut shell);
    assert_eq!(requests, keys);
    moved(&mut shell, many_deleted(op, Ok(counts(2, 0, 0))));
    assert_eq!(shell.requests.unreadable(), 1);
}

#[test]
fn a_deletion_of_many_says_what_its_answer_counted_whatever_the_list_holds() {
    for (done, said) in [
        (counts(2, 0, 0), Said::DeletedMany(counts(2, 0, 0))),
        (counts(1, 1, 0), Said::DeletedMany(counts(1, 1, 0))),
        (counts(1, 0, 1), Said::DeletedMany(counts(1, 0, 1))),
        (counts(0, 2, 0), Said::DeletedMany(counts(0, 2, 0))),
        (counts(0, 1, 1), Said::DeletedMany(counts(0, 1, 1))),
        (counts(0, 0, 2), Said::Gone),
    ] {
        for list in [
            request_list(vec![]),
            request_list(vec![marta()]),
            unreadable_list(vec![], 1, 1),
        ] {
            let (mut shell, op) = deleting_all();
            moved(&mut shell, many_deleted(op, Ok(done)));
            assert_eq!(shell.request_ask, None, "{done:?}");
            assert_eq!(pane(&shell).said, Some(said), "{done:?}");
            assert_eq!(shell.requests.unreadable(), done.unreadable, "{done:?}");
            answered(&mut shell, Ok(list));
            assert_eq!(pane(&shell).said, Some(said), "{done:?}");
        }
    }
}

// ---- late answers and the lock ------------------------------------------------

#[test]
fn a_late_answer_of_another_request_changes_nothing() {
    let failed = Err(AcceptFault::Unreachable);
    let (mut shell, right) = accepting();
    for event in [
        accepted(op(99), 11, failed),
        accepted(right, 12, failed),
        deleted(right, 11, Err(RequestDeleteFault::Store)),
        many_deleted(right, Err(RequestDeleteFault::Store)),
        port(PortAnswer::RequestsLoaded {
            op: op(99),
            answer: Ok(request_list(vec![])),
        }),
        port(PortAnswer::NumberLoaded {
            op: op(99),
            account: key(11),
            answer: Ok(number()),
        }),
        verified(op(99), 11, Err(NumberFault::Mismatch)),
    ] {
        assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
    }
    // The control: the answer that is waited for moves it.
    moved(&mut shell, accepted(right, 11, failed));
    assert!(matches!(
        shell.request_ask,
        Some(RequestAsk::Accept { fault: Some(_), .. })
    ));
}

#[test]
fn a_number_for_a_request_that_is_no_longer_chosen_is_dropped() {
    let mut shell = on_marta(RequestTrust::KeysChanged);
    let effect = moved(&mut shell, user(UserEvent::ComparePressed));
    let ShellEffect::LoadNumber { op, account } = effect else {
        panic!("no number is read: {effect:?}");
    };
    moved(&mut shell, user(UserEvent::RequestPressed(key(12))));
    let answer = PortAnswer::NumberLoaded {
        op,
        account,
        answer: Ok(number()),
    };
    assert_eq!(refused(&mut shell, port(answer)), Refusal::Unexpected);
}

#[test]
fn a_late_success_reads_the_lists_again_and_claims_nothing() {
    for (event, contacts) in [
        (accepted(op(99), 11, Ok(Accepted::default())), true),
        (deleted(op(99), 11, Ok(())), false),
        (many_deleted(op(99), Ok(counts(2, 0, 0))), false),
    ] {
        let mut shell = on_page(vec![marta(), nobody()]);
        let effect = moved(&mut shell, event);
        let read = reading(&shell);
        assert_eq!(effect, ShellEffect::LoadRequests { op: read });
        assert_eq!(pane(&shell).said, None);
        let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
        assert_eq!(effect == reload(&shell), contacts);
    }
}

#[test]
fn lock_drops_the_requests_and_an_answer_after_it_is_refused() {
    let (mut shell, op) = accepting();
    moved(&mut shell, user(UserEvent::LockPressed));
    moved(&mut shell, port(PortAnswer::Locked));
    assert_eq!(shell, Shell::new());
    for event in [
        accepted(op, 11, Ok(Accepted::default())),
        deleted(op, 11, Ok(())),
        many_deleted(op, Ok(counts(2, 0, 0))),
        port(PortAnswer::RequestsLoaded {
            op,
            answer: Ok(request_list(vec![marta()])),
        }),
    ] {
        assert_eq!(refused(&mut shell, event), Refusal::Unexpected);
    }
    // After the unlock the list is read from the store, and nothing is claimed.
    let effect = moved(&mut shell, port(PortAnswer::Started(Ok(report()))));
    let op = reading(&shell);
    assert_eq!(effect, ShellEffect::LoadRequests { op });
    assert_eq!(shell.main, Main::Home);
}

#[test]
fn a_message_of_an_unnamed_sender_opens_no_request() {
    let mut shell = on_page(vec![nobody()]);
    let before = pane(&shell).clone();
    let text = MessageText::new("hello".to_owned());
    moved(&mut shell, ShellEvent::Runtime(ChatEvent::Unnamed { text }));
    assert_eq!(pane(&shell), &before);
}

// ---- the words --------------------------------------------------------------

#[test]
fn each_refusal_of_an_accept_or_a_deletion_has_words_that_claim_no_success() {
    let words = english();
    let mut claims = Vec::new();
    for &fault in ACCEPT_FAULTS {
        let notice = strings::accept_fault(fault);
        let said = format!("{} {}", words.plain(notice.title), words.plain(notice.text));
        assert!(!said.contains("Added"), "{fault:?}: {said}");
        assert!(!claims.contains(&said), "two reasons say {said}");
        claims.push(said);
    }
    for &fault in REQUEST_DELETE_FAULTS {
        let notice = strings::delete_fault(fault);
        let said = format!("{} {}", words.plain(notice.title), words.plain(notice.text));
        assert!(
            !said.contains("deleted.") || said.starts_with("Nothing was deleted."),
            "{said}"
        );
    }
    // Nothing is known after the account closed: neither accepted nor not.
    let closed = strings::accept_fault(AcceptFault::Closed);
    let said = words.plain(closed.text).to_string();
    assert!(!said.contains("accept"), "{said}");
}

#[test]
fn the_words_after_a_match_are_the_ones_for_a_compared_number() {
    assert_eq!(
        english()
            .plain(strings::chip(RequestTrust::Compared))
            .to_string(),
        "Number compared"
    );
    for trust in [RequestTrust::NotCompared, RequestTrust::KeysChanged] {
        assert_eq!(
            english().plain(strings::chip(trust)).to_string(),
            "Not confirmed"
        );
    }
    for key in [
        strings::intro(true),
        strings::accept_body(RequestTrust::Compared),
        strings::chip(RequestTrust::Compared),
    ] {
        let said = english().plain(key).to_string().to_lowercase();
        assert!(!said.contains("not confirmed"), "{said}");
        assert!(!said.contains("verified"), "{said}");
    }
}
