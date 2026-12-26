// SPDX-License-Identifier: AGPL-3.0-only
//! The messages that were not sent: the text stays in the field until it is
//! stored, what stands in the profile is drawn once and is sent or deleted by a
//! press only, and the list of chats says it.

use super::composer::{submit, text, with_ada};
use super::conversation::{chatting, conversation, listed};
use super::delivery::{FAILED, again, with_states};
use super::{enter, moved, page_asked, page_comes, port, refused, unsent, user};
use crate::model::shell::{
    Beside, ComposerPhase, Ends, Full, MessageKey, Names, Outgoing, PortAnswer, Refusal,
    SendTicket, Shell, ShellEffect, ShellEvent, UnsentDeletion, UserEvent,
};
use crate::port::chat::{
    AccountKey, ChatEvent, ChatPage, ContactPage, DeleteUnsentFault, Delivery, Direction,
    HistoryPosition, HistorySlice, Line, LinkState, SendFault, SendOutcome, StoreFault, Trust,
    UnsentText, UnsentTexts,
};
use crate::port::doubles::chat::{
    chat_row, contact, key, line, names_of, own_line, row, sent_at, slice, told,
};
use crate::text::cut::LINES_PER_PIECE;

/// The answer that the text of `ticket` to Ada was stored, or was not.
fn stored(ticket: SendTicket, answer: Result<u64, StoreFault>) -> ShellEvent {
    port(PortAnswer::TextStored {
        to: key(1),
        ticket,
        answer: answer.map(row),
    })
}

/// The answer of the send of `ticket` to Ada.
pub(super) fn sent(ticket: SendTicket, answer: Result<SendOutcome, SendFault>) -> ShellEvent {
    port(PortAnswer::Sent {
        to: key(1),
        ticket,
        answer,
    })
}

/// A page with `lines` and the messages `texts` that were not sent.
pub(super) fn holds(lines: Vec<Line>, texts: &[(u64, &str)]) -> HistorySlice {
    let texts = texts.iter().map(|(place, words)| UnsentText {
        row: row(*place),
        text: text(words),
    });
    HistorySlice {
        unsent: Some(UnsentTexts {
            texts: texts.collect(),
            unreadable: 0,
        }),
        ..slice(lines)
    }
}

/// The newest page of Ada, `page`, came.
#[track_caller]
pub(super) fn read(shell: &mut Shell, page: HistorySlice) {
    page_comes(shell, None, Ok(page));
}

/// The newest page of Ada, as [`page_asked`] says it.
const NEWEST: (AccountKey, Option<HistoryPosition>) = (key(1), None);

/// The ticket and what is sent, of `effect`.
#[track_caller]
pub(super) fn send_of(effect: &ShellEffect) -> (SendTicket, Outgoing) {
    let ShellEffect::Send { to, what, ticket } = effect else {
        panic!("no send: {effect:?}");
    };
    assert_eq!(*to, key(1));
    (*ticket, what.clone())
}

/// The messages of an earlier run that the chat draws as not sent.
fn left(shell: &Shell) -> Vec<&str> {
    let left = shell.left_unsent(conversation(shell)).texts;
    left.into_iter().map(|one| one.text.as_text()).collect()
}

/// The pending rows of Ada, each with why it failed.
fn pending(shell: &Shell) -> Vec<(&str, Option<SendFault>)> {
    let rows = shell.pending_of(key(1)).iter();
    rows.map(|row| (row.text.as_text(), row.failed)).collect()
}

/// The names of the side column that say "Not sent", and all of them.
fn listed_unsent(shell: &Shell) -> (Vec<String>, Vec<String>) {
    let rows = shell.column().rows;
    let name = |row: &crate::model::shell::ColumnRow| row.contact.name.text().to_owned();
    let marked = rows.iter().filter(|row| row.unsent).map(name).collect();
    (marked, rows.iter().map(name).collect())
}

#[test]
fn the_field_keeps_the_text_until_it_is_stored() {
    let mut shell = with_ada();
    let before = shell.composer(key(1));
    let (ticket, what) = send_of(&moved(&mut shell, submit("hola")));
    assert_eq!(
        what,
        Outgoing::Typed {
            text: text("hola"),
            replaces: None
        }
    );
    // The form is the same one, so the page keeps the text in it; a visit to
    // another chat draws it anew with the text. Nothing is shown as sending.
    let storing = shell.composer(key(1));
    assert_eq!(storing.phase, ComposerPhase::Storing(ticket));
    assert_eq!(storing.form, before.form);
    assert_eq!(storing.refill, Some(text("hola")));
    assert_eq!(pending(&shell), []);
    assert_eq!(refused(&mut shell, submit("again")), Refusal::Busy);
    // A lock now does not know whether the text is stored.
    assert!(shell.waits_for_a_send() && !shell.holds_a_draft());
    // An answer of another send is nobody's.
    let other = stored(SendTicket::new(99), Ok(1));
    assert_eq!(refused(&mut shell, other), Refusal::Unexpected);
    moved(&mut shell, stored(ticket, Ok(1)));
    let empty = shell.composer(key(1));
    assert_eq!((empty.phase, empty.refill), (ComposerPhase::Ready, None));
    assert_eq!(empty.form, before.form + 1);
    assert_eq!(pending(&shell), [("hola", None)]);
    assert_eq!(shell.pending_of(key(1))[0].unsent(), Some(row(1)));
}

#[test]
fn a_text_that_could_not_be_stored_stays_in_the_field_and_nothing_is_sent() {
    for fault in [
        StoreFault::Full,
        StoreFault::Refused(SendFault::Busy),
        StoreFault::NotWritten,
        StoreFault::Refused(SendFault::Closed),
    ] {
        let mut shell = with_ada();
        let form = shell.composer(key(1)).form;
        let (ticket, _) = send_of(&moved(&mut shell, submit("hola")));
        let effect = moved(&mut shell, stored(ticket, Err(fault)));
        assert_eq!(effect, ShellEffect::None, "{fault:?}");
        let composer = shell.composer(key(1));
        assert_eq!(composer.phase, ComposerPhase::NotStored(fault));
        assert_eq!((composer.form, composer.refill), (form, Some(text("hola"))));
        assert_eq!(pending(&shell), [], "{fault:?}");
        // The only copy is in the field: a lock says that it is lost. When nobody
        // knows whether it was stored, a lock says that.
        let unknown = fault == StoreFault::Refused(SendFault::Closed);
        assert_eq!(shell.holds_a_draft(), !unknown, "{fault:?}");
        assert_eq!(shell.waits_for_a_send(), unknown, "{fault:?}");
        // The next press is taken.
        send_of(&moved(&mut shell, submit("hola")));
    }
}

#[test]
fn a_contact_deleted_while_a_text_is_stored_takes_no_answer() {
    let mut shell = with_ada();
    let (ticket, _) = send_of(&moved(&mut shell, submit("hola")));
    shell.composers.remove(&key(1));
    assert_eq!(
        refused(&mut shell, stored(ticket, Ok(1))),
        Refusal::Unexpected
    );
}

#[test]
fn try_again_sends_the_same_unsent_text() {
    let mut shell = with_ada();
    let (ticket, _) = send_of(&enter(&mut shell, submit("hola")));
    moved(&mut shell, sent(ticket, Err(SendFault::Unreachable)));
    let press = user(UserEvent::RetryPendingPressed(ticket));
    let (next, what) = send_of(&moved(&mut shell, press));
    assert_eq!(what, Outgoing::Unsent(unsent(ticket)));
    assert_eq!(shell.pending_of(key(1))[0].unsent(), Some(unsent(ticket)));
    // One of an earlier run is sent in the same way, and drawn once meanwhile.
    moved(&mut shell, sent(next, Err(SendFault::Unreachable)));
    let mut shell = chatting(listed(), 1, holds(Vec::new(), &[(4, "uno"), (5, "dos")]));
    assert_eq!(left(&shell), ["uno", "dos"]);
    let press = || user(UserEvent::RetryUnsentPressed(row(4)));
    let (ticket, what) = send_of(&moved(&mut shell, press()));
    assert_eq!(what, Outgoing::Unsent(row(4)));
    assert_eq!(
        (left(&shell), pending(&shell)),
        (vec!["dos"], vec![("uno", None)])
    );
    assert_eq!(refused(&mut shell, press()), Refusal::Unexpected);
    let mut outcome = sent_at(4, "uno");
    outcome.slice.unsent = None;
    moved(&mut shell, sent(ticket, Ok(outcome)));
    assert_eq!((left(&shell), pending(&shell)), (vec!["dos"], vec![]));
}

#[test]
fn an_unsent_message_is_never_sent_without_a_press() {
    let left_over = || holds(Vec::new(), &[(4, "uno")]);
    let mut shell = chatting(listed(), 1, left_over());
    let (ticket, _) = send_of(&enter(&mut shell, submit("dos")));
    moved(&mut shell, sent(ticket, Err(SendFault::Unreachable)));
    for _ in 0..3 {
        let page = shell.page_answer(None, Ok(left_over()));
        for event in [
            port(PortAnswer::ChatsLoaded(Ok(ChatPage {
                unsent: vec![contact(1, "Ada")],
                ..ChatPage::default()
            }))),
            page,
            ShellEvent::Runtime(ChatEvent::Link(LinkState::Unreachable)),
            ShellEvent::Runtime(ChatEvent::Link(LinkState::Connected)),
            ShellEvent::Runtime(ChatEvent::Received { from: key(1) }),
        ] {
            let shown = format!("{event:?}");
            if let crate::model::shell::Outcome::Moved(effect) = shell.apply(event) {
                let sends = matches!(effect, ShellEffect::Send { .. });
                assert!(!sends, "{shown}: {effect:?}");
            }
        }
    }
    assert_eq!(left(&shell), ["uno"]);
    assert_eq!(pending(&shell), [("dos", Some(SendFault::Unreachable))]);
}

#[test]
fn an_unsent_text_is_not_sent_while_sending_is_paused_and_can_be_deleted() {
    let mut shell = chatting(listed(), 1, holds(Vec::new(), &[(4, "uno")]));
    for contact in &mut shell.contacts.rows {
        contact.trust = Trust::KeysChangedVerified;
    }
    let retry = user(UserEvent::RetryUnsentPressed(row(4)));
    assert_eq!(refused(&mut shell, retry), Refusal::Paused);
    let delete = user(UserEvent::DeleteUnsentPressed(row(4)));
    let expected = ShellEffect::DeleteUnsent {
        with: key(1),
        row: row(4),
    };
    assert_eq!(moved(&mut shell, delete), expected);
}

#[test]
fn a_text_put_back_after_a_full_history_replaces_its_unsent_text() {
    for (fault, full) in [
        (SendFault::ConversationFull, Full::Chat),
        (SendFault::HistoryFull, Full::Device),
    ] {
        let mut shell = with_ada();
        let (first, _) = send_of(&enter(&mut shell, submit("hola")));
        moved(&mut shell, sent(first, Err(fault)));
        let composer = shell.composer(key(1));
        assert_eq!(composer.phase, ComposerPhase::Full(full));
        assert_eq!(composer.unsent, Some(unsent(first)));
        // The text is in the profile, so a lock loses nothing.
        assert!(!shell.holds_a_draft() && !shell.waits_for_a_send());
        let press = moved(&mut shell, submit("hola, later"));
        let (second, what) = send_of(&press);
        let replacing = Outgoing::Typed {
            text: text("hola, later"),
            replaces: Some(unsent(first)),
        };
        assert_eq!(what, replacing, "{fault:?}");
        // No room for the new one: the old one is still behind the field.
        moved(&mut shell, stored(second, Err(StoreFault::Full)));
        assert_eq!(shell.composer(key(1)).unsent, Some(unsent(first)));
        let (third, what) = send_of(&moved(&mut shell, submit("hola, later")));
        assert_eq!(what, replacing, "{fault:?}");
        moved(&mut shell, stored(third, Ok(9)));
        assert_eq!(shell.composer(key(1)).unsent, None);
        assert_eq!(pending(&shell), [("hola, later", None)]);
    }
}

#[test]
fn a_full_history_puts_back_the_text_of_an_earlier_run_too() {
    let mut shell = chatting(listed(), 1, holds(Vec::new(), &[(4, "uno")]));
    let press = user(UserEvent::RetryUnsentPressed(row(4)));
    let (ticket, _) = send_of(&moved(&mut shell, press));
    moved(&mut shell, sent(ticket, Err(SendFault::HistoryFull)));
    let composer = shell.composer(key(1));
    assert_eq!(
        (composer.refill, composer.unsent),
        (Some(text("uno")), Some(row(4)))
    );
    assert_eq!((left(&shell), pending(&shell)), (vec![], vec![]));
}

#[test]
fn a_replaced_text_that_was_sent_meanwhile_is_read_again_and_says_nothing() {
    let mut shell = with_ada();
    let (first, _) = send_of(&enter(&mut shell, submit("hola")));
    moved(&mut shell, sent(first, Err(SendFault::HistoryFull)));
    let (second, _) = send_of(&moved(&mut shell, submit("hola")));
    let effect = moved(&mut shell, stored(second, Err(StoreFault::NotThere)));
    assert_eq!(page_asked(&effect), NEWEST);
    let composer = shell.composer(key(1));
    assert_eq!(composer.phase, ComposerPhase::Ready);
    assert_eq!(
        (composer.refill, composer.unsent),
        (Some(text("hola")), None)
    );
}

#[test]
fn a_retry_of_a_stored_message_makes_no_unsent_text() {
    let mut shell = with_states(&[FAILED]);
    let (ticket, what) = send_of(&moved(&mut shell, again(0)));
    assert_eq!(what, Outgoing::Again(text("text 0")));
    moved(&mut shell, sent(ticket, Err(SendFault::NotSent)));
    assert_eq!(shell.pending_of(key(1))[0].unsent(), None);
    // The row that the refused send left is the message still.
    let press = user(UserEvent::RetryPendingPressed(ticket));
    let (_, what) = send_of(&moved(&mut shell, press));
    assert_eq!(what, Outgoing::Again(text("text 0")));
    assert_eq!(listed_unsent(&shell).0, Vec::<String>::new());
}

#[test]
fn a_send_with_no_known_end_is_shown_from_what_the_profile_holds() {
    for fault in [SendFault::Closed, SendFault::NotSaved] {
        let mut shell = with_ada();
        let (ticket, _) = send_of(&enter(&mut shell, submit("hola")));
        let place = 700 + ticket.value();
        let effect = moved(&mut shell, sent(ticket, Err(fault)));
        assert_eq!(page_asked(&effect), NEWEST, "{fault:?}");
        assert_eq!(pending(&shell), [("hola", Some(fault))]);
        // It is there still: it was not sent, and can be.
        let mut unsent_still = shell.clone();
        read(&mut unsent_still, holds(Vec::new(), &[(place, "hola")]));
        assert_eq!(
            pending(&unsent_still),
            [("hola", Some(SendFault::Unclassified))]
        );
        assert_eq!(left(&unsent_still), Vec::<&str>::new());
        let press = user(UserEvent::RetryPendingPressed(ticket));
        send_of(&moved(&mut unsent_still, press));
        // It is a message of the history: its row stands for it.
        let line = own_line(place, "hola", told(1, Delivery::Waiting));
        read(&mut shell, holds(vec![line], &[]));
        assert_eq!((left(&shell), pending(&shell)), (vec![], vec![]));
        assert_eq!(conversation(&shell).lines.len(), 1);
    }
}

#[test]
fn a_page_older_than_a_send_with_no_known_end_does_not_decide_it_for_good() {
    for fault in [SendFault::Closed, SendFault::NotSaved] {
        let mut shell = with_ada();
        // Asked for before the send began, answered after it ended.
        let received = ShellEvent::Runtime(ChatEvent::Received { from: key(1) });
        let ShellEffect::LoadPage(before) = moved(&mut shell, received) else {
            panic!("no read of a page");
        };
        let (ticket, _) = send_of(&enter(&mut shell, submit("hola")));
        let place = 700 + ticket.value();
        moved(&mut shell, sent(ticket, Err(fault)));
        let page = PortAnswer::PageLoaded {
            read: before,
            answer: Ok(holds(Vec::new(), &[(place, "hola")])),
        };
        moved(&mut shell, port(page));
        assert_eq!(pending(&shell).len(), 1, "{fault:?}");
        assert_eq!(conversation(&shell).ends, Ends::AfterThePage);
        // The page that the refusal asked for: it is a message of the history.
        let line = own_line(place, "hola", told(1, Delivery::Waiting));
        read(&mut shell, holds(vec![line], &[]));
        assert_eq!((left(&shell), pending(&shell)), (vec![], vec![]));
        assert_eq!(conversation(&shell).lines.len(), 1, "{fault:?}");
        assert_eq!(conversation(&shell).ends, Ends::Known);
    }
}

#[test]
fn a_page_read_while_a_send_runs_leaves_its_row_as_it_is() {
    let mut shell = with_ada();
    enter(&mut shell, submit("hola"));
    read(&mut shell, holds(Vec::new(), &[]));
    assert_eq!(pending(&shell), [("hola", None)]);
}

#[test]
fn a_text_that_is_not_there_any_more_is_read_again_and_says_nothing() {
    let mut shell = chatting(listed(), 1, holds(Vec::new(), &[(4, "uno")]));
    let press = user(UserEvent::RetryUnsentPressed(row(4)));
    let (ticket, _) = send_of(&moved(&mut shell, press));
    let effect = moved(&mut shell, sent(ticket, Err(SendFault::NotThere)));
    assert_eq!(page_asked(&effect), NEWEST);
    assert_eq!((left(&shell), pending(&shell)), (vec![], vec![]));
}

#[test]
fn a_text_in_the_field_is_not_drawn_as_not_sent_too() {
    let mut shell = with_ada();
    let (ticket, _) = send_of(&enter(&mut shell, submit("hola")));
    moved(&mut shell, sent(ticket, Err(SendFault::HistoryFull)));
    // The chat is left and opened again: the profile still holds the text.
    moved(&mut shell, user(UserEvent::ChatPressed(key(2))));
    moved(&mut shell, user(UserEvent::ChatPressed(key(1))));
    let place = 700 + ticket.value();
    read(&mut shell, holds(Vec::new(), &[(place, "hola")]));
    assert_eq!(shell.composer(key(1)).refill, Some(text("hola")));
    assert_eq!(left(&shell), Vec::<&str>::new());
    // The control: another text that was not sent is drawn.
    read(
        &mut shell,
        holds(Vec::new(), &[(place, "hola"), (1, "uno")]),
    );
    assert_eq!(left(&shell), ["uno"]);
}

#[test]
fn an_unsent_text_with_a_stored_message_is_drawn_once() {
    // The message was stored between the two reads of one page.
    let stored = line(4, Direction::Sent, "uno", 0);
    let shell = chatting(listed(), 1, holds(vec![stored], &[(4, "uno")]));
    assert_eq!(left(&shell), Vec::<&str>::new());
}

#[test]
fn delete_message_removes_an_unsent_text() {
    let mut shell = chatting(listed(), 1, holds(Vec::new(), &[(4, "uno"), (5, "dos")]));
    let press = |place| user(UserEvent::DeleteUnsentPressed(row(place)));
    let answer = |place, answer| {
        port(PortAnswer::UnsentDeleted {
            with: key(1),
            row: row(place),
            answer,
        })
    };
    let effect = moved(&mut shell, press(4));
    let expected = ShellEffect::DeleteUnsent {
        with: key(1),
        row: row(4),
    };
    assert_eq!(effect, expected);
    // It is still there until the answer, and takes no other press.
    assert_eq!(left(&shell), ["uno", "dos"]);
    assert_eq!(refused(&mut shell, press(4)), Refusal::Busy);
    let retry = user(UserEvent::RetryUnsentPressed(row(4)));
    assert_eq!(refused(&mut shell, retry), Refusal::Busy);
    // It failed: the message stays and says so, and can be deleted again.
    moved(&mut shell, answer(4, Err(DeleteUnsentFault::Failed)));
    let failed = shell.left_unsent(conversation(&shell)).not_deleted;
    assert_eq!(failed.into_iter().collect::<Vec<_>>(), [row(4)]);
    assert_eq!(left(&shell), ["uno", "dos"]);
    moved(&mut shell, press(4));
    moved(&mut shell, answer(4, Ok(())));
    assert_eq!(left(&shell), ["dos"]);
    assert_eq!(shell.not_deleted.get(&row(4)), None);
    // One that is a message already is read again.
    moved(&mut shell, press(5));
    let effect = moved(&mut shell, answer(5, Err(DeleteUnsentFault::NotThere)));
    assert_eq!(page_asked(&effect), NEWEST);
    assert_eq!(left(&shell), Vec::<&str>::new());
    // Nothing else is deleted: no message that is not there, none that runs.
    assert_eq!(refused(&mut shell, press(9)), Refusal::Unexpected);
    let (ticket, _) = send_of(&enter(&mut shell, submit("tres")));
    let running = || user(UserEvent::DeleteUnsentPressed(unsent(ticket)));
    assert_eq!(refused(&mut shell, running()), Refusal::Unexpected);
    // One that was refused in this run is.
    moved(&mut shell, sent(ticket, Err(SendFault::NotSent)));
    moved(&mut shell, running());
    assert_eq!(
        shell.not_deleted.get(&unsent(ticket)),
        Some(&UnsentDeletion::Runs)
    );
    let press = user(UserEvent::RetryPendingPressed(ticket));
    assert_eq!(refused(&mut shell, press), Refusal::Unexpected);
    moved(&mut shell, answer(700 + ticket.value(), Ok(())));
    assert_eq!(pending(&shell), []);
}

/// `shell` after the history of Ada was deleted.
fn without_history(mut shell: Shell) -> Shell {
    moved(&mut shell, user(UserEvent::EraseThisPressed));
    let effect = moved(&mut shell, user(UserEvent::EraseConfirmed));
    let ShellEffect::DeleteHistory { op, with } = effect else {
        panic!("no deletion: {effect:?}");
    };
    // Its dialog is over the chat until the answer: the field takes no press.
    assert_eq!(
        refused(&mut shell, submit("meanwhile")),
        Refusal::Unexpected
    );
    let answer = Ok(());
    moved(
        &mut shell,
        port(PortAnswer::HistoryDeleted { op, with, answer }),
    );
    shell
}

#[test]
fn a_deleted_history_leaves_no_row_that_was_not_sent() {
    let mut shell = chatting(listed(), 1, holds(Vec::new(), &[(4, "uno")]));
    let (ticket, _) = send_of(&enter(&mut shell, submit("dos")));
    moved(&mut shell, sent(ticket, Err(SendFault::NotSent)));
    let shell = without_history(shell);
    assert_eq!((left(&shell), pending(&shell)), (vec![], vec![]));
    assert_eq!(listed_unsent(&shell).0, Vec::<String>::new());
}

#[test]
fn a_text_in_the_field_after_a_deletion_is_stored_by_the_next_press() {
    let mut shell = with_ada();
    let (ticket, _) = send_of(&enter(&mut shell, submit("hola")));
    moved(&mut shell, sent(ticket, Err(SendFault::ConversationFull)));
    let mut shell = without_history(shell);
    let composer = shell.composer(key(1));
    assert_eq!(
        (composer.refill, composer.unsent),
        (Some(text("hola")), None)
    );
    // It is nowhere else now.
    assert!(shell.holds_a_draft());
    let (ticket, what) = send_of(&moved(&mut shell, submit("hola")));
    let new = Outgoing::Typed {
        text: text("hola"),
        replaces: None,
    };
    assert_eq!(what, new);
    moved(&mut shell, stored(ticket, Ok(8)));
    moved(&mut shell, sent(ticket, Ok(sent_at(8, "hola"))));
    assert_eq!((left(&shell), pending(&shell)), (vec![], vec![]));
    assert_eq!(conversation(&shell).lines.len(), 1);
}

#[test]
fn a_contact_with_only_an_unsent_text_is_in_the_list_of_chats() {
    let mut shell = listed();
    let more = Some(crate::port::chat::ContactsCursor::new(7));
    let page = |unsent| {
        port(PortAnswer::ChatsLoaded(Ok(ChatPage {
            rows: vec![chat_row(contact(1, "Ada"), Direction::Received, "hi", 0)],
            more,
            unsent,
            ..ChatPage::default()
        })))
    };
    moved(&mut shell, page(vec![contact(1, "Ada"), contact(5, "Eve")]));
    // Eve has no message and is on no page read: she is over the chats, once.
    let names = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(
        listed_unsent(&shell),
        (names(&["Eve", "Ada"]), names(&["Eve", "Ada"]))
    );
    let account = key(5);
    moved(&mut shell, user(UserEvent::ChatPressed(account)));
    assert_eq!(conversation(&shell).with, account, "her chat opens");
    moved(
        &mut shell,
        port(PortAnswer::ContactsLoaded(Ok(ContactPage {
            rows: vec![contact(1, "Ada"), contact(2, "Bruno"), contact(5, "Eve")],
            ..ContactPage::default()
        }))),
    );
    shell.chats.more = None;
    let all = names(&["Eve", "Ada", "Bruno"]);
    assert_eq!(listed_unsent(&shell), (names(&["Eve", "Ada"]), all));
}

#[test]
fn a_contact_with_only_an_unsent_text_has_the_mark_of_a_name_like_another() {
    let mut shell = listed();
    let rows = [contact(1, "Ada"), contact(5, "ada"), contact(3, "Bruno")];
    shell.names = Names::of(names_of(&rows));
    let answer = ChatPage {
        rows: vec![chat_row(rows[0].clone(), Direction::Received, "hi", 0)],
        unsent: rows[1..].to_vec(),
        ..ChatPage::default()
    };
    moved(&mut shell, port(PortAnswer::ChatsLoaded(Ok(answer))));
    let column = shell.column().rows.into_iter();
    let marks: Vec<_> = column
        .map(|row| (row.contact.account, row.unsent, row.mark.is_some()))
        .collect();
    for one in [
        (key(5), true, true),
        (key(3), true, false),
        (key(1), false, true),
    ] {
        assert!(marks.contains(&one), "{one:?}: {marks:?}");
    }
}

#[test]
fn the_list_says_not_sent_from_the_refusal_on_and_not_while_the_send_runs() {
    let mut shell = with_ada();
    let (ticket, _) = send_of(&enter(&mut shell, submit("hola")));
    // A read of the chats found the text while its send runs.
    shell.chats.unsent = vec![contact(1, "Ada")];
    assert_eq!(listed_unsent(&shell).0, Vec::<String>::new());
    let mut refused_one = shell.clone();
    moved(&mut refused_one, sent(ticket, Err(SendFault::NotSent)));
    assert_eq!(listed_unsent(&refused_one).0, ["Ada"]);
    moved(&mut shell, sent(ticket, Ok(sent_at(0, "hola"))));
    assert_eq!(listed_unsent(&shell).0, Vec::<String>::new());
}

#[test]
fn the_list_does_not_say_not_sent_of_a_send_whose_end_is_not_known() {
    for fault in [SendFault::NotSaved, SendFault::Closed] {
        let mut shell = with_ada();
        let (ticket, _) = send_of(&enter(&mut shell, submit("hola")));
        shell.chats.due = false;
        shell.chats.loading = false;
        moved(&mut shell, user(UserEvent::ChatPressed(key(2))));
        // Her chat is not open: the list is read, which knows what the profile
        // holds, and the row of the send says nothing.
        let effect = moved(&mut shell, sent(ticket, Err(fault)));
        assert!(
            matches!(effect, ShellEffect::LoadChats { .. }),
            "{fault:?}: {effect:?}"
        );
        assert_eq!(listed_unsent(&shell).0, Vec::<String>::new(), "{fault:?}");
        let held = ChatPage {
            unsent: vec![contact(1, "Ada")],
            ..ChatPage::default()
        };
        moved(&mut shell, port(PortAnswer::ChatsLoaded(Ok(held))));
        assert_eq!(listed_unsent(&shell).0, ["Ada"], "{fault:?}");
    }
}

#[test]
fn a_long_unsent_text_shown_whole_stays_whole_when_it_is_sent() {
    let tall = vec!["a line"; LINES_PER_PIECE + 1].join("\n");
    let mut shell = chatting(listed(), 1, holds(Vec::new(), &[(4, &tall)]));
    let key = MessageKey::Unsent(row(4));
    moved(&mut shell, user(UserEvent::MorePressed(key)));
    assert_eq!(conversation(&shell).cuts.pieces(key), 2);
    let press = user(UserEvent::RetryUnsentPressed(row(4)));
    let (ticket, _) = send_of(&moved(&mut shell, press));
    let cuts = &conversation(&shell).cuts;
    assert_eq!(cuts.pieces(MessageKey::Pending(ticket)), 2);
}

#[test]
fn a_message_sent_again_offers_no_button_after_a_restart_either() {
    let mut shell = with_states(&[FAILED]);
    let (ticket, _) = send_of(&moved(&mut shell, again(0)));
    let mut outcome = sent_at(1, "text 0");
    let lines = vec![
        own_line(0, "text 0", told(1, FAILED)),
        own_line(1, "text 0", told(1, Delivery::Sent)),
    ];
    outcome.slice = slice(lines.clone());
    moved(&mut shell, sent(ticket, Ok(outcome)));
    assert_eq!(refused(&mut shell, again(0)), Refusal::Busy);
    // A new run knows the two messages and no more, and that is enough: the old
    // one says that its text is below, and offers nothing.
    let mut shell = chatting(listed(), 1, slice(lines));
    let states: Vec<_> = shell.drawn(conversation(&shell));
    assert_eq!(states.len(), 2);
    assert!(states[0].no_retry);
    assert_eq!(states[0].beside, Beside::SameTextBelow);
    assert_eq!(refused(&mut shell, again(0)), Refusal::Busy);
}
