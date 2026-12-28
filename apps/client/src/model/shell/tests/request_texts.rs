// SPDX-License-Identifier: AGPL-3.0-only
//! The messages of the requests: when they are read, how often, and what the
//! accept does while they are not. Also what an add refused for changed keys
//! leads to.

use super::requests::{
    accepted, accepting, after, answered, changed, chosen, marta, nobody, on_marta, on_page, pane,
    trusted, verified,
};
use super::{moved, op, port, read_due, refused, user};
use crate::model::shell::strings::requests as strings;
use crate::model::shell::{
    AddFlow, AddPhase, AddStep, Check, Full, Main, MessageKey, Number, Op, PortAnswer, Refusal,
    RequestAsk, Said, Shell, ShellEffect, ShellEvent, Texts, UserEvent, Way,
};
use crate::port::chat::{
    AcceptFault, Accepted, AddFault, ChatEvent, ListFault, MessageText, RequestKey, RequestLine,
    RequestTexts, RequestTrust, TextsFault, Trust, TypedNumber,
};
use crate::port::doubles::chat::{
    TEXTS_FAULTS, added, card_found, found, key, number, request, request_list, request_texts,
};
use crate::text::requests::{accept, request as words};

/// The read of texts that runs, and its request.
#[track_caller]
fn texts_read(shell: &Shell) -> (Op, RequestKey) {
    pane(shell).reading.expect("a read of texts runs")
}

/// Answers the read of texts that runs.
#[track_caller]
fn texts_answered(shell: &mut Shell, answer: Result<RequestTexts, TextsFault>) -> ShellEffect {
    let (op, _) = texts_read(shell);
    moved(shell, port(PortAnswer::RequestTextsLoaded { op, answer }))
}

/// The runtime kept a message of the account `byte` with its request.
fn wrote(byte: u8) -> ShellEvent {
    let from = Some(key(byte));
    ShellEvent::Runtime(ChatEvent::RequestsChanged { from })
}

/// The page that just opened over `rows`, with the setting read and no text.
fn opened(rows: Vec<RequestLine>) -> Shell {
    let mut shell = super::requests::holding(rows);
    moved(&mut shell, user(UserEvent::RequestsPressed));
    let op = shell.strangers.running.expect("the setting is read");
    let answer = Ok(false);
    moved(&mut shell, port(PortAnswer::StrangersRead { op, answer }));
    shell
}

/// The page with Marta chosen, before her messages are read.
fn choosing() -> Shell {
    after(
        on_page(vec![marta(), nobody()]),
        UserEvent::RequestPressed(key(11)),
    )
}

// ---- the reads --------------------------------------------------------------

#[test]
fn the_page_reads_one_request_at_a_time_and_each_first_line_once() {
    let mut shell = opened(vec![marta(), nobody()]);
    assert_eq!(texts_read(&shell).1, marta().key());
    let effect = texts_answered(&mut shell, Ok(request_texts(&[(1, "One"), (2, "Two")])));
    let (op, request) = texts_read(&shell);
    assert_eq!(request, nobody().key());
    assert_eq!(effect, ShellEffect::LoadRequestTexts { op, request });
    assert_eq!(
        texts_answered(&mut shell, Ok(request_texts(&[]))),
        ShellEffect::None
    );
    let line = |shell: &Shell, row: RequestLine| {
        let first = pane(shell).first(row.key());
        first.map(|text| text.as_text().to_owned())
    };
    assert_eq!(line(&shell, marta()).as_deref(), Some("One"));
    assert_eq!(line(&shell, nobody()), None);
    // Away from the page nothing is read, and nothing stays.
    let mut away = after(shell, UserEvent::ContactPressed(key(1)));
    moved(&mut away, wrote(11));
    let effect = answered(&mut away, Ok(request_list(vec![marta(), nobody()])));
    assert!(!matches!(effect, ShellEffect::LoadRequestTexts { .. }));
}

#[test]
fn ten_messages_of_one_sender_cost_one_read_of_the_first_line() {
    let mut shell = opened(vec![marta()]);
    let mut reads = 1;
    texts_answered(&mut shell, Ok(request_texts(&[(1, "One")])));
    for _ in 0..10 {
        moved(&mut shell, wrote(11));
        while shell.requests.loading.is_some() {
            answered(&mut shell, Ok(request_list(vec![marta()])));
        }
        while pane(&shell).reading.is_some() {
            reads += 1;
            texts_answered(&mut shell, Ok(request_texts(&[(1, "One")])));
        }
    }
    assert_eq!(reads, 1);
    // The control: a request with no line held is read again when it is named.
    let mut shell = opened(vec![nobody()]);
    texts_answered(&mut shell, Err(TextsFault::Unclassified));
    moved(&mut shell, wrote(12));
    let effect = answered(&mut shell, Ok(request_list(vec![nobody()])));
    assert!(matches!(effect, ShellEffect::LoadRequestTexts { .. }));
}

#[test]
fn ten_messages_after_a_first_one_that_draws_nothing_cost_one_read() {
    let blank = || Ok(request_texts(&[(1, "\u{200b}")]));
    let listed = |shell: &mut Shell| answered(shell, Ok(request_list(vec![marta()])));
    let mut shell = opened(vec![marta()]);
    texts_answered(&mut shell, blank());
    assert_eq!(pane(&shell).first(marta().key()), None);
    for _ in 0..10 {
        moved(&mut shell, wrote(11));
        assert_eq!(listed(&mut shell), ShellEffect::None);
        assert_eq!(pane(&shell).reading, None);
    }
    // The control: a request that holds no text yet is read again, once.
    let mut shell = opened(vec![marta()]);
    texts_answered(&mut shell, Ok(request_texts(&[])));
    moved(&mut shell, wrote(11));
    let effect = listed(&mut shell);
    assert!(matches!(effect, ShellEffect::LoadRequestTexts { .. }));
    texts_answered(&mut shell, Ok(request_texts(&[(1, "One")])));
    let shown = pane(&shell).first(marta().key()).map(MessageText::as_text);
    assert_eq!(shown, Some("One"));
    moved(&mut shell, wrote(11));
    assert_eq!(listed(&mut shell), ShellEffect::None);
}

#[test]
fn a_text_read_for_the_page_ends_the_reads_of_the_first_line() {
    // The row found no text. Then the page of the request read one that draws
    // nothing, and the person went on to another request.
    let mut shell = opened(vec![marta(), nobody()]);
    texts_answered(&mut shell, Ok(request_texts(&[])));
    texts_answered(&mut shell, Ok(request_texts(&[(1, "Hi")])));
    for (account, text) in [(11, "\u{200b}"), (12, "Hi")] {
        moved(&mut shell, user(UserEvent::RequestPressed(key(account))));
        texts_answered(&mut shell, Ok(request_texts(&[(1, text)])));
    }
    moved(&mut shell, wrote(11));
    let effect = answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    assert_eq!(effect, ShellEffect::None);
}

#[test]
fn the_messages_on_the_page_are_read_again_only_when_their_sender_wrote() {
    let list = || Ok(request_list(vec![marta(), nobody()]));
    let mut shell = on_marta(RequestTrust::NotCompared);
    for event in [wrote(12), changed()] {
        moved(&mut shell, event);
        assert_eq!(answered(&mut shell, list()), ShellEffect::None);
    }
    let held = chosen(&shell).texts.clone();
    moved(&mut shell, wrote(11));
    let effect = answered(&mut shell, list());
    let (op, request) = texts_read(&shell);
    assert_eq!(effect, ShellEffect::LoadRequestTexts { op, request });
    assert_eq!(request, marta().key());
    // What was read stays on the page meanwhile, and the accept with it.
    assert_eq!(chosen(&shell).texts, held);
    assert!(chosen(&shell).may_accept());
    let more = request_texts(&[(1000, "Hi"), (2000, "There")]);
    texts_answered(&mut shell, Ok(more.clone()));
    assert_eq!(chosen(&shell).texts, Texts::Held(more));
}

#[test]
fn an_answer_that_nobody_waits_for_is_refused() {
    let mut shell = choosing();
    let (running, _) = texts_read(&shell);
    let late = |op| {
        let answer = Ok(request_texts(&[(1, "Late")]));
        port(PortAnswer::RequestTextsLoaded { op, answer })
    };
    assert_eq!(refused(&mut shell, late(op(9999))), Refusal::Unexpected);
    // The person goes to the other request: the answer is no text of that one.
    moved(&mut shell, user(UserEvent::RequestPressed(key(12))));
    moved(&mut shell, late(running));
    assert_eq!(chosen(&shell).line, nobody());
    assert_eq!(chosen(&shell).texts, Texts::Reading);
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    assert_eq!(refused(&mut shell, late(running)), Refusal::Unexpected);
}

#[test]
fn a_request_that_is_gone_when_its_messages_are_read_says_so() {
    let mut shell = choosing();
    let effect = texts_answered(&mut shell, Err(TextsFault::Gone));
    assert!(matches!(effect, ShellEffect::LoadRequests { .. }));
    assert_eq!(pane(&shell).chosen, None);
    assert_eq!(pane(&shell).said, Some(Said::Gone));
}

// ---- the accept -------------------------------------------------------------

#[test]
fn an_accept_waits_until_the_messages_were_read() {
    let mut shell = choosing();
    assert_eq!(chosen(&shell).texts, Texts::Reading);
    assert!(!chosen(&shell).may_accept());
    assert_eq!(
        refused(&mut shell, user(UserEvent::RequestAcceptPressed)),
        Refusal::Paused
    );
    // The control: once they were read it goes on, with no text as well.
    for texts in [request_texts(&[]), request_texts(&[(1, "Hi")])] {
        let mut shell = shell.clone();
        texts_answered(&mut shell, Ok(texts));
        assert!(chosen(&shell).may_accept());
        moved(&mut shell, user(UserEvent::RequestAcceptPressed));
        assert!(shell.request_ask.is_some());
    }
}

#[test]
fn every_failed_read_turns_the_accept_off_and_leaves_try_again_and_the_deletion() {
    for &fault in TEXTS_FAULTS {
        if fault == TextsFault::Gone {
            continue;
        }
        let mut shell = choosing();
        texts_answered(&mut shell, Err(fault));
        assert_eq!(chosen(&shell).texts, Texts::Failed(fault));
        assert!(!chosen(&shell).may_accept(), "{fault:?}");
        assert_eq!(
            refused(&mut shell, user(UserEvent::RequestAcceptPressed)),
            Refusal::Paused
        );
        let mut deleting = shell.clone();
        moved(&mut deleting, user(UserEvent::RequestDeletePressed));
        assert!(matches!(
            deleting.request_ask,
            Some(RequestAsk::Delete { .. })
        ));
        let effect = moved(&mut shell, user(UserEvent::RequestTextsRetryPressed));
        let (op, request) = texts_read(&shell);
        assert_eq!(effect, ShellEffect::LoadRequestTexts { op, request });
        assert_eq!(
            refused(&mut shell, user(UserEvent::RequestTextsRetryPressed)),
            Refusal::Unexpected
        );
        read_due(&mut shell);
        assert!(chosen(&shell).may_accept(), "{fault:?}");
    }
}

#[test]
fn an_accept_refused_for_changed_keys_shows_the_screen_of_the_changed_keys() {
    let (mut shell, op) = accepting();
    moved(&mut shell, accepted(op, 11, Err(AcceptFault::KeysChanged)));
    // The library marked the account: the list that is read again says so.
    let list = vec![trusted(marta(), RequestTrust::KeysChanged), nobody()];
    answered(&mut shell, Ok(request_list(list)));
    moved(&mut shell, user(UserEvent::RequestCancelled));
    assert_eq!(chosen(&shell).line.trust, RequestTrust::KeysChanged);
    assert!(!chosen(&shell).may_accept());
    let effect = moved(&mut shell, user(UserEvent::ComparePressed));
    assert!(matches!(effect, ShellEffect::LoadNumber { account, .. } if account == key(11)));
    // After the comparison the same accept goes on.
    let mut shell = compared(shell);
    moved(&mut shell, user(UserEvent::RequestAcceptPressed));
    let effect = moved(&mut shell, user(UserEvent::RequestConfirmed));
    assert!(matches!(effect, ShellEffect::AcceptRequest { .. }));
}

/// `shell` after the number of Marta, which is being computed, was compared and
/// matched, and the list was read again.
#[track_caller]
fn compared(mut shell: Shell) -> Shell {
    let Number::Loading(op) = chosen(&shell).number else {
        panic!("no number is computed: {:?}", chosen(&shell).number)
    };
    let answer = Ok(number());
    let account = key(11);
    moved(
        &mut shell,
        port(PortAnswer::NumberLoaded {
            op,
            account,
            answer,
        }),
    );
    let typed = TypedNumber::new("12345".to_owned());
    let effect = moved(&mut shell, user(UserEvent::NumberSubmitted(typed)));
    let ShellEffect::Verify { op, .. } = effect else {
        panic!("nothing is compared: {effect:?}");
    };
    moved(&mut shell, verified(op, 11, Ok(Trust::Verified)));
    let list = vec![trusted(marta(), RequestTrust::Compared), nobody()];
    answered(&mut shell, Ok(request_list(list)));
    read_due(&mut shell);
    assert_eq!(chosen(&shell).check, Check::Done);
    shell
}

#[test]
fn a_full_history_is_said_on_the_page_and_the_request_stays() {
    let (mut shell, op) = accepting();
    let effect = moved(&mut shell, accepted(op, 11, Err(AcceptFault::HistoryFull)));
    assert!(matches!(effect, ShellEffect::LoadRequests { .. }));
    assert_eq!(shell.request_ask, None);
    assert_eq!(pane(&shell).full_notice(), Some(Full::Accept));
    assert_eq!(chosen(&shell).line, marta());
    answered(&mut shell, Ok(request_list(vec![marta(), nobody()])));
    assert_eq!(pane(&shell).full_notice(), Some(Full::Accept));
    // The accept is offered still: with room made, the next one goes.
    assert!(chosen(&shell).may_accept());
    moved(&mut shell, user(UserEvent::RequestAcceptPressed));
    assert_eq!(pane(&shell).full_notice(), None);
}

// ---- how much is drawn ------------------------------------------------------

#[test]
fn a_long_message_of_a_request_is_completed_by_its_own_button() {
    let long = vec!["a line"; crate::text::cut::LINES_PER_PIECE + 1].join("\n");
    let mut shell = choosing();
    texts_answered(&mut shell, Ok(request_texts(&[(1, "Hi"), (2, &long)])));
    let more = |place| user(UserEvent::MorePressed(MessageKey::Request(place)));
    for place in [0, 2] {
        assert_eq!(refused(&mut shell, more(place)), Refusal::Unexpected);
    }
    assert_eq!(chosen(&shell).cuts.pieces(MessageKey::Request(1)), 1);
    moved(&mut shell, more(1));
    assert!(chosen(&shell).cuts.completed(MessageKey::Request(1)));
    // The next request starts with nothing completed.
    moved(&mut shell, user(UserEvent::RequestPressed(key(12))));
    read_due(&mut shell);
    assert_eq!(chosen(&shell).cuts.pieces(MessageKey::Request(1)), 1);
}

// ---- an add refused for changed keys ------------------------------------------

/// The add flow while it adds Marta, by her username and by her card.
fn adding() -> [(Shell, Op); 2] {
    let running = op(500);
    let step = AddStep::Adding(running);
    let by_name = AddFlow {
        way: Way::Username,
        phase: AddPhase::Chosen {
            typed: crate::port::chat::SearchText::new("marta".to_owned()),
            found: vec![found(11, "marta")],
            chosen: found(11, "marta"),
            step: step.clone(),
        },
        compared: false,
    };
    let by_card = AddFlow {
        way: Way::Card,
        phase: AddPhase::CardRead {
            card: card_found(11),
            step,
        },
        compared: false,
    };
    [by_name, by_card].map(|flow| {
        let mut shell = super::requests::holding(vec![marta(), nobody()]);
        shell.add = Some(flow);
        (shell, running)
    })
}

/// The answer that the add `op` was refused with `fault`.
fn not_added(op: Op, fault: AddFault) -> ShellEvent {
    let answer = Err(fault);
    port(PortAnswer::Added { op, answer })
}

#[test]
fn an_add_refused_for_changed_keys_leads_to_the_comparison_and_then_goes_on() {
    // The request of the person is the first place to compare, also when the number
    // could be compared on the card of the add.
    for fault in [AddFault::KeysChanged, AddFault::KeysToCompare] {
        an_add_goes_on_after_the_comparison_of_the_request(fault);
    }
}

#[track_caller]
fn an_add_goes_on_after_the_comparison_of_the_request(fault: AddFault) {
    for (mut shell, op) in adding() {
        let effect = moved(&mut shell, not_added(op, fault));
        assert!(matches!(effect, ShellEffect::LoadRequests { .. }));
        let list = vec![trusted(marta(), RequestTrust::KeysChanged), nobody()];
        answered(&mut shell, Ok(request_list(list)));
        assert_eq!(shell.add_compares(), Some(key(11)));
        assert!(!shell.holds(key(11)), "nobody was added");
        let effect = moved(&mut shell, user(UserEvent::ComparePressed));
        assert!(matches!(effect, ShellEffect::LoadNumber { account, .. } if account == key(11)));
        assert_eq!(shell.add, None);
        assert_eq!(chosen(&shell).line.account, key(11));
        // After the comparison the add of the same person goes on.
        let shell = compared(shell);
        let (added_shell, op) = &adding()[0];
        let mut again = Shell {
            add: added_shell.add.clone(),
            ..shell
        };
        let answer = Ok(added(11, "Marta").into());
        moved(&mut again, port(PortAnswer::Added { op: *op, answer }));
        assert!(matches!(
            again.add.as_ref().map(|flow| &flow.phase),
            Some(AddPhase::Added { .. })
        ));
    }
}

#[test]
fn a_comparison_after_an_add_never_blocks_the_list() {
    for (mut shell, op) in adding() {
        let rows = vec![trusted(marta(), RequestTrust::KeysChanged), nobody()];
        shell.requests.list = Some(request_list(rows));
        moved(&mut shell, not_added(op, AddFault::KeysChanged));
        answered(&mut shell, Err(ListFault::Store));
        assert_eq!(shell.add_compares(), Some(key(11)));
        let effect = moved(&mut shell, user(UserEvent::ComparePressed));
        assert!(matches!(effect, ShellEffect::LoadNumber { .. }));
        // No read is marked as running that nobody asked for.
        assert_eq!(shell.requests.loading, None);
        let effect = moved(&mut shell, user(UserEvent::RequestsRetryPressed));
        assert!(matches!(effect, ShellEffect::LoadRequests { .. }));
    }
}

#[test]
fn an_add_refused_for_changed_keys_of_a_person_with_no_request_offers_no_comparison() {
    for (mut shell, op) in adding() {
        shell.requests.list = Some(request_list(vec![nobody()]));
        moved(&mut shell, not_added(op, AddFault::KeysChanged));
        answered(&mut shell, Ok(request_list(vec![nobody()])));
        assert_eq!(shell.add_compares(), None);
        assert_eq!(
            refused(&mut shell, user(UserEvent::ComparePressed)),
            Refusal::Unexpected
        );
    }
    // The control: another refusal of the same person offers none either.
    for (mut shell, op) in adding() {
        moved(&mut shell, not_added(op, AddFault::Unreachable));
        assert_eq!(shell.add_compares(), None);
    }
}

// ---- the words ----------------------------------------------------------------

#[test]
fn the_line_after_an_accept_speaks_of_messages_only_when_one_is_in_the_chat() {
    let done = |texts, removed, not_kept| Accepted {
        no_reply: false,
        removed,
        texts,
        not_kept,
    };
    for (done, key) in [
        (done(1, 0, false), accept::ACCEPTED),
        (done(3, 2, false), accept::ACCEPTED),
        (done(0, 0, false), accept::ACCEPTED_NO_TEXT),
        (done(2, 2, false), accept::ACCEPTED_NO_TEXT),
        (done(0, 0, true), accept::ACCEPTED_NO_TEXT),
        (done(3, 0, true), accept::ACCEPTED_NO_TEXT),
    ] {
        assert_eq!(strings::accepted(&done), key, "{done:?}");
    }
}

#[test]
fn the_note_under_the_messages_calls_nobody_unconfirmed_after_a_match() {
    for many in [false, true] {
        let compared = strings::texts_note(RequestTrust::Compared, many);
        assert_eq!(compared, words::MESSAGE_NOT_CHECKED);
        for trust in [RequestTrust::NotCompared, RequestTrust::KeysChanged] {
            let key = if many {
                words::MESSAGES_NOTE_MANY
            } else {
                words::MESSAGE_NOTE
            };
            assert_eq!(strings::texts_note(trust, many), key, "{trust:?}");
        }
    }
}

#[test]
fn nothing_the_shell_prints_about_itself_holds_a_text_of_a_stranger() {
    let planted = "planted-7b1e";
    let row = request(11, Some(planted), 1000);
    let mut shell = opened(vec![row]);
    let texts = || Ok(request_texts(&[(1, planted)]));
    texts_answered(&mut shell, texts());
    moved(&mut shell, user(UserEvent::RequestPressed(key(11))));
    let (op, _) = texts_read(&shell);
    let answer = PortAnswer::RequestTextsLoaded {
        op,
        answer: texts(),
    };
    assert!(!format!("{answer:?}").contains(planted));
    moved(&mut shell, port(answer));
    let Main::Requests(pane) = &shell.main else {
        panic!("not on the requests");
    };
    assert_eq!(pane.firsts.len(), 1);
    assert!(!format!("{:?}", pane.firsts).contains(planted));
    assert!(!format!("{:?}", chosen(&shell).texts).contains(planted));
    // The control: the text is held.
    assert_eq!(chosen(&shell).texts, Texts::Held(texts().expect("texts")));
}
