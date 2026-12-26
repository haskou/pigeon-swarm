// SPDX-License-Identifier: AGPL-3.0-only
//! The lines about the devices of a contact: when the changes are listed, what a
//! press ends, how long a press waits, and where the focus goes.

use super::conversation::{conversation, listed};
use super::nodes::STORED;
use super::unsent::{holds, send_of};
use super::{moved, op, page_comes, port, refused, user};
use crate::model::first_run::notices::{ANSWER_WAIT, OverPage};
use crate::model::shell::contact_devices::{Buttons, Element, Trouble};
use crate::model::shell::{
    Beside, ComposerPhase, ContactDevices, MessageKey, Op, Outcome, PortAnswer, Refusal,
    SETTLED_AFTER, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::account_at::OwnNodeSays;
use crate::port::chat::DeviceLineKind::{Added, Removed};
use crate::port::chat::{
    AddedBy, ChatEvent, DeleteUnsentFault, Delivery, DeviceLine, DeviceLineId, DeviceLineKind,
    DeviceLinesFault, Direction, HasWritten, HistorySlice, LinkState, MAX_MESSAGE_BYTES,
    MessageText, NodeAnswer, NotEnded, NotSavedWhy, StoreFault,
};
use crate::port::doubles::chat::{
    at, device_line, key, known_as, line, own_devices, own_line, row, slice, told,
};
use crate::port::doubles::node_address;
use crate::port::notices::Unread;
use crate::text::cut::LINES_PER_PIECE;

/// The page of the messages of Ada at the places from `first` to `last`. The one
/// at place 6 is long: it offers "Show more of it".
fn page(first: u64, last: u64) -> HistorySlice {
    let long = "a line\n".repeat(3 * LINES_PER_PIECE - 1);
    let message = |place| {
        let text = if place == 6 { &long } else { "x" };
        line(place, Direction::Received, text, place)
    };
    slice((first..=last).map(message).collect())
}

/// The page `lines` of the chat with Ada came, asked with `older`.
#[track_caller]
fn paged(shell: &mut Shell, older: Option<u64>, lines: HistorySlice) -> ShellEffect {
    page_comes(shell, older.map(at), Ok(lines))
}

/// The operation of the list that `effect` asks for, of the devices of Ada.
#[track_caller]
fn asked(effect: &ShellEffect) -> Op {
    let ShellEffect::ListContactDevices { op, with } = effect else {
        panic!("no list was asked for: {effect:?}");
    };
    assert_eq!(*with, key(1));
    *op
}

/// The chat with Ada is opened by a press on its row, and its messages at places
/// 5 to 7 are read, and then the own devices; the list that runs then.
#[track_caller]
fn opens(shell: &mut Shell) -> Op {
    opens_with(shell, page(5, 7))
}

/// As [`opens`], with the messages `read`.
#[track_caller]
fn opens_with(shell: &mut Shell, read: HistorySlice) -> Op {
    moved(shell, user(UserEvent::ChatPressed(key(1))));
    let ShellEffect::LoadDevices { op } = paged(shell, None, read) else {
        panic!("the own devices are read first");
    };
    let answer = Ok(own_devices(Vec::new()));
    let effect = moved(shell, port(PortAnswer::DevicesLoaded { op, answer }));
    asked(&effect)
}

/// The chat with Ada, just opened and read with the messages at places 5 to 7,
/// and the list that runs.
fn opened() -> (Shell, Op) {
    let mut shell = listed();
    let op = opens(&mut shell);
    (shell, op)
}

/// The answer of the list `op`.
fn list(op: Op, answer: Result<Vec<DeviceLine>, DeviceLinesFault>) -> ShellEvent {
    port(PortAnswer::ContactDevicesListed { op, answer })
}

/// The answer of the ending `op`.
fn end(op: Op, answer: Result<(), NotEnded>) -> ShellEvent {
    port(PortAnswer::ContactDevicesEnded { op, answer })
}

/// A removal numbered `id` of `count` devices.
fn removed(id: u64, count: u32) -> DeviceLine {
    device_line(id, Removed, count, Some(1_000))
}

/// An addition numbered `id` of one device, seen after the removals.
fn added(id: u64) -> DeviceLine {
    device_line(id, Added, 1, Some(2_000))
}

/// The chat with Ada, whose list gave `lines`; the wait still runs.
fn with(lines: Vec<DeviceLine>) -> Shell {
    let (mut shell, op) = opened();
    assert_eq!(moved(&mut shell, list(op, Ok(lines))), ShellEffect::None);
    shell
}

/// `shell` after its wait.
#[track_caller]
fn rested(mut shell: Shell) -> Shell {
    let op = shell.devices_wait().expect("a wait");
    moved(&mut shell, port(PortAnswer::DevicesSettled { op }));
    assert_eq!(devices(&shell).buttons(), Buttons::Ready);
    shell
}

/// The lines of the open chat.
fn devices(shell: &Shell) -> &ContactDevices {
    &conversation(shell).contact_devices
}

/// The kind and the count of each line.
fn drawn(shell: &Shell) -> Vec<(DeviceLineKind, u32)> {
    let lines = devices(shell).lines().iter();
    lines.map(|one| (one.line.kind, one.line.count)).collect()
}

/// "Got it" on the line drawn with `id`.
fn got_it(id: u64) -> ShellEvent {
    user(UserEvent::DeviceLineSeen(DeviceLineId::new(id)))
}

/// Presses "Got it" on the line drawn with `id`, and gives its operation.
#[track_caller]
fn press(shell: &mut Shell, id: u64) -> Op {
    let ShellEffect::EndContactDevices { op, line } = moved(shell, got_it(id)) else {
        panic!("no ending was asked for");
    };
    assert_eq!(line, DeviceLineId::new(id));
    op
}

/// The runtime says that the devices of some contact changed.
fn wake() -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::ContactDevicesChanged)
}

/// What went wrong.
fn trouble(shell: &Shell) -> Option<Trouble> {
    devices(shell).trouble().map(|(trouble, _)| trouble)
}

/// The element of the sentence about what went wrong.
#[track_caller]
fn sentence(shell: &Shell) -> Element {
    devices(shell).trouble().expect("a trouble").1
}

/// Whether anything of the lines asks for the focus.
fn asks_for_the_focus(shell: &Shell) -> bool {
    let devices = devices(shell);
    let lines = devices.lines().iter().map(|one| one.sentence);
    let said = devices.trouble().map(|(_, sentence)| sentence);
    lines.chain(said).any(|one| devices.focuses(one)) || devices.focuses_the_message_box()
}

#[test]
fn the_changes_are_listed_once_the_messages_of_the_opened_chat_were_read() {
    let mut shell = listed();
    let op = opens(&mut shell);
    assert_eq!(devices(&shell).lines(), []);
    let lines = vec![removed(1, 1), added(2)];
    assert_eq!(moved(&mut shell, list(op, Ok(lines))), ShellEffect::None);
    assert_eq!(drawn(&shell), [(Removed, 1), (Added, 1)]);
}

#[test]
fn the_older_change_stands_first_and_one_with_no_time_keeps_the_order_of_the_library() {
    let old = device_line(2, Added, 1, Some(500));
    assert_eq!(
        drawn(&with(vec![removed(1, 1), old])),
        [(Added, 1), (Removed, 1)]
    );
    let unknown = device_line(2, Added, 1, None);
    assert_eq!(
        drawn(&with(vec![removed(1, 1), unknown])),
        [(Removed, 1), (Added, 1)]
    );
}

#[test]
fn an_empty_list_draws_nothing_and_one_that_failed_says_so_until_the_next_good_one() {
    let shell = with(Vec::new());
    assert_eq!((drawn(&shell), trouble(&shell)), (Vec::new(), None));
    assert_eq!(shell.devices_wait(), None);

    let (mut shell, op) = opened();
    let effect = moved(&mut shell, list(op, Err(DeviceLinesFault::NotRead)));
    // No list runs by itself.
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(trouble(&shell), Some(Trouble::Unread));
    assert!(!asks_for_the_focus(&shell));

    let op = asked(&moved(&mut shell, wake()));
    assert_eq!(trouble(&shell), Some(Trouble::Unread));
    moved(&mut shell, list(op, Ok(Vec::new())));
    assert_eq!(trouble(&shell), None);

    // An account that closed says nothing here.
    let (mut shell, op) = opened();
    moved(&mut shell, list(op, Err(DeviceLinesFault::Closed)));
    assert_eq!((drawn(&shell), trouble(&shell)), (Vec::new(), None));
}

#[test]
fn a_list_that_failed_keeps_the_lines_with_their_buttons_off() {
    for fault in [DeviceLinesFault::NotRead, DeviceLinesFault::Closed] {
        let mut shell = rested(with(vec![removed(1, 1), added(2)]));
        let op = asked(&moved(&mut shell, wake()));
        moved(&mut shell, list(op, Err(fault)));
        assert_eq!(drawn(&shell), [(Removed, 1), (Added, 1)]);
        assert_eq!(devices(&shell).buttons(), Buttons::Off);
        assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
        // Not after the wait either.
        if let Some(op) = shell.devices_wait() {
            moved(&mut shell, port(PortAnswer::DevicesSettled { op }));
        }
        assert_eq!(devices(&shell).buttons(), Buttons::Off);
        assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
        assert!(!asks_for_the_focus(&shell));
    }
}

#[test]
fn a_press_counts_700_ms_after_the_line_was_drawn_and_ends_the_number_that_was_drawn() {
    assert_eq!(SETTLED_AFTER, ANSWER_WAIT);
    assert_eq!(SETTLED_AFTER.as_millis(), 700);
    let mut shell = with(vec![removed(1, 2), added(2)]);
    assert_eq!(devices(&shell).buttons(), Buttons::NotReady);
    assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
    let mut shell = rested(shell);
    // A number that no line was drawn with ends nothing.
    assert_eq!(refused(&mut shell, got_it(3)), Refusal::Unexpected);
    press(&mut shell, 2);
    // One ending at a time.
    assert_eq!(devices(&shell).buttons(), Buttons::Off);
    assert_eq!(refused(&mut shell, got_it(1)), Refusal::Busy);
}

#[test]
fn what_moves_the_buttons_or_changes_a_number_begins_the_wait_again() {
    let ready = || rested(with(vec![removed(1, 1)]));
    let sent = UserEvent::SendSubmitted {
        to: key(1),
        text: MessageText::new("x".to_owned()),
    };
    let more = MessageKey::Stored(row(6));
    for (what, lines) in [
        ("a count", vec![removed(3, 2)]),
        ("a time", vec![device_line(3, Removed, 1, Some(9))]),
        ("another line", vec![removed(3, 1), added(4)]),
    ] {
        let mut shell = ready();
        let op = asked(&moved(&mut shell, wake()));
        moved(&mut shell, list(op, Ok(lines)));
        assert_waits_again(shell, what);
    }
    for (what, event) in [
        ("a message of this session", lost()),
        ("an own message", user(sent)),
        ("more of a message", user(UserEvent::MorePressed(more))),
    ] {
        let mut shell = ready();
        moved(&mut shell, event);
        assert_waits_again(shell, what);
    }
    let mut shell = ready();
    paged(&mut shell, None, page(8, 8));
    assert_waits_again(shell, "a message");
}

/// A message of Ada that could not be saved.
fn lost() -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
        from: key(1),
        why: NotSavedWhy::Other,
        text: MessageText::new("x".to_owned()),
    })
}

/// The page says whether the end of the chat is in view.
#[track_caller]
fn end_seen(shell: &mut Shell, in_view: bool) {
    let place = conversation(shell).end_place().expect("an end mark");
    moved(shell, ShellEvent::End { place, in_view });
}

#[test]
fn the_button_over_the_end_of_the_chat_begins_the_wait_again_when_it_comes_and_when_it_goes() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    for in_view in [false, true] {
        end_seen(&mut shell, in_view);
        assert_eq!(conversation(&shell).offers_the_end(), !in_view);
        assert_waits_again(shell.clone(), "the button over the end");
        shell = rested(shell);
    }
    // The control: the same answer again moves nothing.
    end_seen(&mut shell, true);
    assert_eq!(devices(&shell).buttons(), Buttons::Ready);
}

#[test]
fn the_note_over_the_message_box_begins_the_wait_again_when_a_message_that_is_not_drawn_ends_it() {
    let mut shell = listed();
    shell.contacts.rows[0] = known_as(1, "Ada", AddedBy::Card, HasWritten::NoneStored);
    let own = slice(vec![line(5, Direction::Sent, "x", 5)]);
    let op = opens_with(&mut shell, own);
    moved(&mut shell, list(op, Ok(vec![removed(1, 1)])));
    end_seen(&mut shell, false);
    let mut shell = rested(shell);
    assert!(shell.awaits_answer());
    moved(&mut shell, lost());
    assert!(!shell.awaits_answer());
    assert_eq!(shell.drawn_local(conversation(&shell)), []);
    assert_waits_again(shell, "the note over the message box");
}

/// The newest page of Ada, read again with the messages `texts` that were not
/// sent, and `unreadable` more that cannot be read.
#[track_caller]
fn unsent(shell: &mut Shell, texts: &[(u64, &str)], unreadable: usize) {
    let mut read = holds(page(5, 7).lines, texts);
    if let Some(unsent) = &mut read.unsent {
        unsent.unreadable = unreadable;
    }
    paged(shell, None, read);
}

#[test]
fn what_is_drawn_of_the_messages_that_were_not_sent_begins_the_wait_again() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let one: &[(u64, &str)] = &[(9, "hola")];
    for (what, texts, unreadable) in [
        ("a text comes", one, 0),
        ("one cannot be read", one, 1),
        ("two cannot be read", one, 2),
        ("all can be read", one, 0),
        ("the text goes", &[], 0),
        ("the text comes back", one, 0),
    ] {
        unsent(&mut shell, texts, unreadable);
        assert_waits_again(shell.clone(), what);
        shell = rested(shell);
        // The control: the same page again moves nothing.
        unsent(&mut shell, texts, unreadable);
        assert_eq!(devices(&shell).buttons(), Buttons::Ready, "{what}");
    }
    // The line that a deletion failed. While it runs nothing is drawn of it.
    let delete = || user(UserEvent::DeleteUnsentPressed(row(9)));
    moved(&mut shell, delete());
    assert_eq!(devices(&shell).buttons(), Buttons::Ready);
    let not_deleted = PortAnswer::UnsentDeleted {
        with: key(1),
        row: row(9),
        answer: Err(DeleteUnsentFault::Failed),
    };
    moved(&mut shell, port(not_deleted));
    assert_waits_again(shell.clone(), "a deletion that failed");
    let mut shell = rested(shell);
    moved(&mut shell, delete());
    assert_waits_again(shell, "a new try to delete");
}

#[test]
fn a_message_that_was_not_sent_stands_under_the_lines_about_devices() {
    let shell = with(vec![removed(1, 1)]);
    let line = devices(&shell).lines()[0];
    assert!(line.is_under(MessageKey::Stored(row(7)), Some(at(7))));
    assert!(!line.is_under(MessageKey::Unsent(row(9)), None));
}

#[test]
fn the_second_line_under_a_message_begins_the_wait_again_when_it_comes_and_when_it_goes() {
    let own = |change, state| own_line(5, "x", told(change, state));
    let mut shell = listed();
    shell.contacts.rows[0] = known_as(1, "Ada", AddedBy::Card, HasWritten::NoneStored);
    let op = opens_with(&mut shell, slice(vec![own(1, Delivery::Sent)]));
    moved(&mut shell, list(op, Ok(vec![removed(1, 1)])));
    let mut shell = rested(shell);
    let beside = |shell: &Shell| shell.drawn(conversation(shell))[0].beside;
    for (change, state, said) in [
        (2, Delivery::Waiting, Beside::UntilAnswer),
        (3, Delivery::Sent, Beside::Nothing),
    ] {
        paged(&mut shell, None, slice(vec![own(change, state)]));
        assert_eq!(beside(&shell), said);
        assert_waits_again(shell.clone(), "the line about an answer");
        shell = rested(shell);
    }
    // The same text is sent once more below: the older one says so.
    let lost = own(4, Delivery::NoAnswer);
    paged(&mut shell, None, slice(vec![lost.clone()]));
    let mut shell = rested(shell);
    paged(&mut shell, None, holds(vec![lost], &[(9, "x")]));
    assert_eq!(beside(&shell), Beside::SameTextBelow);
    assert_waits_again(shell, "the line about the same text below");
}

#[test]
fn each_note_of_a_text_that_did_not_leave_the_message_box_begins_the_wait_again() {
    let sends = |typed: &str| {
        user(UserEvent::SendSubmitted {
            to: key(1),
            text: MessageText::new(typed.to_owned()),
        })
    };
    let mut shell = rested(with(vec![removed(1, 1)]));
    for over in [1, 2] {
        moved(&mut shell, sends(&"a".repeat(MAX_MESSAGE_BYTES + over)));
        let phase = shell.composer(key(1)).phase;
        assert!(matches!(phase, ComposerPhase::TooLong(_)), "{phase:?}");
        assert_waits_again(shell.clone(), "how much is too long");
        shell = rested(shell);
    }
    // The note goes while the text is stored, and another comes when it was not.
    let (ticket, _) = send_of(&moved(&mut shell, sends("hola")));
    assert_waits_again(shell.clone(), "a text that is being stored");
    let mut shell = rested(shell);
    let fault = StoreFault::NotWritten;
    let not_stored = PortAnswer::TextStored {
        to: key(1),
        ticket,
        answer: Err(fault),
    };
    moved(&mut shell, port(not_stored));
    let phase = shell.composer(key(1)).phase;
    assert_eq!(phase, ComposerPhase::NotStored(fault));
    assert_waits_again(shell, "a text that was not stored");
}

#[test]
fn another_name_in_the_banner_about_the_own_node_begins_the_wait_again() {
    let another = |name: &str| {
        ShellEvent::Runtime(ChatEvent::OwnNode {
            node: node_address(STORED),
            name_and_port: name.to_owned(),
            answer: NodeAnswer::Another,
        })
    };
    let mut shell = rested(with(vec![removed(1, 1)]));
    for name in ["one.example.org:2049", "another-name.example.org:2049"] {
        moved(&mut shell, another(name));
        assert_waits_again(shell.clone(), name);
        shell = rested(shell);
    }
}

#[test]
fn the_notice_that_the_own_node_has_no_account_begins_the_wait_again_when_it_comes_and_goes() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    for (says, shown) in [(OwnNodeSays::NotHeld, true), (OwnNodeSays::Held, false)] {
        let report = || {
            ShellEvent::Runtime(ChatEvent::AccountAtOwnNode {
                node: node_address(STORED),
                says,
            })
        };
        moved(&mut shell, report());
        assert_eq!(shell.node_lacks_account(), shown);
        assert_waits_again(shell.clone(), "the notice about the own node");
        shell = rested(shell);
        // The control: the same report again moves nothing.
        moved(&mut shell, report());
        assert_eq!(devices(&shell).buttons(), Buttons::Ready);
    }
}

/// Checks that no press on the first line of `shell` counts now, and that one
/// counts after the wait. `what` is what happened just before.
#[track_caller]
fn assert_waits_again(mut shell: Shell, what: &str) {
    assert_eq!(devices(&shell).buttons(), Buttons::NotReady, "{what}");
    let id = devices(&shell).lines()[0].line.id;
    let press = || user(UserEvent::DeviceLineSeen(id));
    let early = refused(&mut shell, press());
    assert_eq!(early, Refusal::Unexpected, "{what}");
    moved(&mut rested(shell), press());
}

#[test]
fn a_notice_over_the_chat_or_at_the_message_box_begins_the_wait_again() {
    let ready = rested(with(vec![removed(1, 1)]));
    let mut offline = ready.clone();
    let link = ChatEvent::Link(LinkState::Unreachable);
    moved(&mut offline, ShellEvent::Runtime(link));
    assert_eq!(devices(&offline).buttons(), Buttons::NotReady);

    // The control: an event that draws nothing in the chat leaves it ready.
    let mut same = ready;
    moved(&mut same, ShellEvent::Runtime(ChatEvent::UsernameChanged));
    assert_eq!(devices(&same).buttons(), Buttons::Ready);
}

#[test]
fn an_older_page_over_the_lines_begins_the_wait_again() {
    let mut shell = listed();
    let op = opens(&mut shell);
    moved(&mut shell, list(op, Ok(vec![removed(1, 1)])));
    let mut shell = rested(shell);
    moved(&mut shell, user(UserEvent::OlderPressed));
    assert_eq!(devices(&shell).buttons(), Buttons::NotReady);
    let mut shell = rested(shell);
    paged(&mut shell, Some(5), page(1, 4));
    assert_eq!(devices(&shell).buttons(), Buttons::NotReady);
}

#[test]
fn a_list_that_says_the_same_keeps_the_button_ready_and_takes_its_new_number() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let op = asked(&moved(&mut shell, wake()));
    moved(&mut shell, list(op, Ok(vec![removed(7, 1)])));
    assert_eq!(devices(&shell).buttons(), Buttons::Ready);
    assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
    press(&mut shell, 7);
}

#[test]
fn the_end_of_an_older_wait_does_not_end_the_one_that_runs() {
    let mut shell = with(vec![removed(1, 1)]);
    let old = shell.devices_wait().expect("a wait");
    paged(&mut shell, None, page(8, 8));
    let over = port(PortAnswer::DevicesSettled { op: old });
    assert_eq!(refused(&mut shell, over), Refusal::Unexpected);
    assert_eq!(devices(&shell).buttons(), Buttons::NotReady);
}

/// `shell` after `event`, which must end no line, whatever else it does.
#[track_caller]
fn ends_nothing(shell: &Shell, event: ShellEvent) -> Shell {
    let mut next = shell.clone();
    let said = format!("{event:?}");
    let outcome = next.apply(event);
    let ends = matches!(
        outcome,
        Outcome::Moved(ShellEffect::EndContactDevices { .. })
    );
    assert!(!ends, "{said} ended a line");
    next
}

#[test]
fn drawing_scrolling_and_the_end_of_a_wait_end_no_line() {
    let mut shell = with(vec![removed(1, 1)]);
    let place = conversation(&shell).end_place().expect("an end mark");
    let op = shell.devices_wait().expect("a wait");
    let message = shell.page_answer(None, Ok(page(8, 8)));
    for event in [
        ShellEvent::End {
            place,
            in_view: false,
        },
        ShellEvent::End {
            place,
            in_view: true,
        },
        port(PortAnswer::DevicesSettled { op }),
        wake(),
        message,
    ] {
        let next = ends_nothing(&shell, event);
        assert_eq!(drawn(&next), [(Removed, 1)]);
    }
}

#[test]
fn sending_escape_the_settings_and_the_other_presses_of_a_chat_end_no_line() {
    let shell = rested(with(vec![removed(1, 1)]));
    let sent = UserEvent::SendSubmitted {
        to: key(1),
        text: MessageText::new("x".to_owned()),
    };
    let next = ends_nothing(&shell, user(sent));
    assert_eq!(drawn(&next), [(Removed, 1)]);
    // Escape in each dialog of a chat, and in the settings.
    for (opens, closes) in [
        (UserEvent::EraseThisPressed, UserEvent::EraseCancelled),
        (UserEvent::AddPressed, UserEvent::CloseAddPressed),
        (UserEvent::SettingsPressed, UserEvent::SettingsClosed),
    ] {
        let over = ends_nothing(&shell, user(opens));
        let next = ends_nothing(&over, user(closes));
        assert_eq!(drawn(&next), [(Removed, 1)]);
    }
}

#[test]
fn leaving_the_chat_and_the_lock_end_no_line_and_the_chat_lists_it_again() {
    let shell = rested(with(vec![removed(1, 1)]));
    ends_nothing(&shell, user(UserEvent::LockPressed));
    for leaves in [
        UserEvent::HomePressed,
        UserEvent::ChatPressed(key(2)),
        UserEvent::RequestsPressed,
        UserEvent::DetailsPressed,
    ] {
        let mut next = ends_nothing(&shell, user(leaves));
        assert_eq!(next.devices_wait(), None);
        moved(&mut next, user(UserEvent::HomePressed));
        let op = opens(&mut next);
        moved(&mut next, list(op, Ok(vec![removed(9, 1)])));
        assert_eq!(drawn(&next), [(Removed, 1)]);
    }
}

#[test]
fn a_press_behind_a_dialog_or_the_settings_is_refused_and_after_it_the_wait_begins_again() {
    for (opens, closes) in [
        (UserEvent::EraseThisPressed, UserEvent::EraseCancelled),
        (UserEvent::SettingsPressed, UserEvent::SettingsClosed),
    ] {
        let mut shell = rested(with(vec![removed(1, 1)]));
        moved(&mut shell, user(opens));
        assert_eq!(shell.devices_wait(), None);
        assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
        moved(&mut shell, user(closes));
        assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
        assert!(!asks_for_the_focus(&shell));
        press(&mut rested(shell), 1);
    }
}

#[test]
fn a_press_behind_a_notice_of_the_own_devices_is_refused_and_each_change_over_the_page_waits_again()
{
    let over = ShellEvent::OverPage;
    let covered = OverPage {
        covered: true,
        waiting: 1,
        ..OverPage::NOTHING
    };
    let mut shell = rested(with(vec![removed(1, 1)]));
    moved(&mut shell, over(covered));
    assert_eq!(shell.devices_wait(), None);
    assert_eq!(devices(&shell).buttons(), Buttons::NotReady);
    assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);

    let bar = OverPage {
        covered: false,
        ..covered
    };
    for (what, over_page) in [
        ("the notice goes", bar),
        ("its number", OverPage { waiting: 2, ..bar }),
        (
            "a bar more",
            OverPage {
                unread: Some(Unread::State),
                ..bar
            },
        ),
        (
            "another text",
            OverPage {
                unread: Some(Unread::Notices),
                ..bar
            },
        ),
        (
            "a new read",
            OverPage {
                unread: Some(Unread::Notices),
                reading: true,
                ..bar
            },
        ),
        ("nothing", OverPage::NOTHING),
    ] {
        moved(&mut shell, over(over_page));
        assert_waits_again(shell.clone(), what);
        shell = rested(shell);
        // The control: the same again begins no wait.
        moved(&mut shell, over(over_page));
        assert_eq!(devices(&shell).buttons(), Buttons::Ready, "{what}");
    }
}

#[test]
fn an_ending_that_was_not_saved_keeps_the_line_says_so_and_lists_it_again_before_the_next_press() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let ending = press(&mut shell, 1);
    let relist = asked(&moved(&mut shell, end(ending, Err(NotEnded))));
    assert_eq!(drawn(&shell), [(Removed, 1)]);
    assert_eq!(trouble(&shell), Some(Trouble::NotSaved(Removed)));
    let first = sentence(&shell);
    assert!(first.is_for_the_focus() && devices(&shell).focuses(first));
    // The number is used: nothing can be pressed until the list came.
    assert_eq!(devices(&shell).buttons(), Buttons::Off);
    assert_eq!(refused(&mut shell, got_it(1)), Refusal::Busy);

    moved(&mut shell, list(relist, Ok(vec![removed(2, 1)])));
    assert_eq!(devices(&shell).buttons(), Buttons::NotReady);
    // The sentence is the same element, and it keeps the focus when the button
    // is drawn anew.
    let mut shell = rested(shell);
    assert_eq!(sentence(&shell), first);
    assert!(devices(&shell).focuses(first));

    // The next failure is said by another element.
    let ending = press(&mut shell, 2);
    assert_eq!(trouble(&shell), None);
    assert!(!asks_for_the_focus(&shell));
    asked(&moved(&mut shell, end(ending, Err(NotEnded))));
    let second = sentence(&shell);
    assert_ne!(second, first);
    assert!(devices(&shell).focuses(second) && !devices(&shell).focuses(first));
}

#[test]
fn when_the_list_after_a_failure_fails_too_its_sentence_takes_the_place_and_the_focus() {
    let mut shell = rested(with(vec![removed(1, 1), added(2)]));
    let ending = press(&mut shell, 1);
    let relist = asked(&moved(&mut shell, end(ending, Err(NotEnded))));
    let first = sentence(&shell);
    moved(&mut shell, list(relist, Err(DeviceLinesFault::NotRead)));
    assert_eq!(trouble(&shell), Some(Trouble::UnreadAfter(Removed)));
    let second = sentence(&shell);
    assert_ne!(second, first);
    assert!(devices(&shell).focuses(second));
    assert_eq!(devices(&shell).buttons(), Buttons::Off);

    // Once the list can be read, the sentence goes and the focus moves nowhere.
    let op = asked(&moved(&mut shell, wake()));
    moved(&mut shell, list(op, Ok(vec![removed(3, 1), added(4)])));
    assert_eq!(trouble(&shell), None);
    assert!(!asks_for_the_focus(&shell));
}

#[test]
fn a_list_that_a_wake_asked_for_and_that_fails_after_a_failure_takes_no_focus() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let ending = press(&mut shell, 1);
    let relist = asked(&moved(&mut shell, end(ending, Err(NotEnded))));
    moved(&mut shell, list(relist, Ok(vec![removed(2, 1)])));
    let op = asked(&moved(&mut shell, wake()));
    moved(&mut shell, list(op, Err(DeviceLinesFault::NotRead)));
    assert_eq!(trouble(&shell), Some(Trouble::UnreadAfter(Removed)));
    assert!(!sentence(&shell).is_for_the_focus());
    assert!(!asks_for_the_focus(&shell));
}

#[test]
fn after_an_ending_the_first_sentence_of_the_other_line_takes_the_focus_as_a_new_element() {
    let mut shell = rested(with(vec![removed(1, 1), added(2)]));
    let before = devices(&shell).lines()[1].sentence;
    assert!(!before.is_for_the_focus());
    let ending = press(&mut shell, 1);
    let relist = asked(&moved(&mut shell, end(ending, Ok(()))));
    assert_eq!(drawn(&shell), [(Added, 1)]);
    let left = devices(&shell).lines()[0].sentence;
    assert!(left != before && devices(&shell).focuses(left));
    // The next list and its wait keep the element.
    moved(&mut shell, list(relist, Ok(vec![added(3)])));
    let mut shell = rested(shell);
    assert_eq!(devices(&shell).lines()[0].sentence, left);

    // With no line left, the message box takes it.
    let ending = press(&mut shell, 3);
    asked(&moved(&mut shell, end(ending, Ok(()))));
    assert_eq!(drawn(&shell), []);
    assert!(devices(&shell).focuses_the_message_box());
    // Until the next press of the person.
    moved(
        &mut shell,
        user(UserEvent::MorePressed(MessageKey::Stored(row(6)))),
    );
    assert!(!asks_for_the_focus(&shell));
}

#[test]
fn a_wake_a_changed_number_and_a_message_ask_for_no_focus() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let op = asked(&moved(&mut shell, wake()));
    assert!(!asks_for_the_focus(&shell));
    moved(&mut shell, list(op, Ok(vec![removed(2, 2), added(3)])));
    assert!(!asks_for_the_focus(&shell));
    paged(&mut shell, None, page(8, 8));
    assert!(!asks_for_the_focus(&shell));
    rested(shell);
}

#[test]
fn a_removal_that_comes_between_the_list_and_the_ending_is_shown_and_waits_for_its_own_press() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let ending = press(&mut shell, 1);
    // One more device is removed while the ending runs.
    assert_eq!(moved(&mut shell, wake()), ShellEffect::None);
    let relist = asked(&moved(&mut shell, end(ending, Ok(()))));
    moved(&mut shell, list(relist, Ok(vec![removed(2, 1)])));
    assert_eq!(drawn(&shell), [(Removed, 1)]);
    assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
    assert_eq!(refused(&mut shell, got_it(2)), Refusal::Unexpected);
    press(&mut rested(shell), 2);
}

#[test]
fn a_chat_holds_one_line_of_each_kind_and_one_call_runs_at_a_time() {
    let (mut shell, op) = opened();
    // However many wakes come while a list runs, one more list follows.
    for _ in 0..3 {
        assert_eq!(moved(&mut shell, wake()), ShellEffect::None);
    }
    let again = asked(&moved(&mut shell, list(op, Ok(vec![removed(1, 1)]))));
    let old = refused(&mut shell, list(op, Ok(vec![removed(1, 1)])));
    assert_eq!(old, Refusal::Unexpected);
    let effect = moved(&mut shell, list(again, Ok(vec![removed(2, 3)])));
    assert_eq!(effect, ShellEffect::None);
    // The older one is not held beside the new one: only the new number counts.
    assert_eq!(drawn(&shell), [(Removed, 3)]);
    let mut shell = rested(shell);
    assert_eq!(refused(&mut shell, got_it(1)), Refusal::Unexpected);
    press(&mut shell, 2);
}

#[test]
fn a_wake_lists_again_only_once_the_end_is_not_out_of_view() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let place = conversation(&shell).end_place().expect("an end mark");
    let seen = |in_view| ShellEvent::End { place, in_view };
    moved(&mut shell, seen(false));
    assert_eq!(moved(&mut shell, wake()), ShellEffect::None);
    // What the person can see can still be ended, and then the list runs.
    let mut pressed = rested(shell.clone());
    let ending = press(&mut pressed, 1);
    asked(&moved(&mut pressed, end(ending, Ok(()))));
    // The end that comes into view marks the messages as shown first.
    let ShellEffect::MarkShown { with, row } = moved(&mut shell, seen(true)) else {
        panic!("the messages are marked first");
    };
    let answer = Ok(());
    asked(&moved(
        &mut shell,
        port(PortAnswer::MarkedShown { with, row, answer }),
    ));
}

#[test]
fn an_answer_that_comes_after_the_chat_was_left_changes_nothing() {
    let mut shell = rested(with(vec![removed(1, 1)]));
    let ending = press(&mut shell, 1);
    moved(&mut shell, user(UserEvent::ChatPressed(key(2))));
    for answer in [Ok(()), Err(NotEnded)] {
        let late = refused(&mut shell, end(ending, answer));
        assert_eq!(late, Refusal::Unexpected);
    }
    let (mut shell, running) = opened();
    moved(&mut shell, user(UserEvent::HomePressed));
    let late = refused(&mut shell, list(running, Ok(vec![removed(1, 1)])));
    assert_eq!(late, Refusal::Unexpected);
    // With no chat open, a wake asks for nothing.
    assert_eq!(moved(&mut shell, wake()), ShellEffect::None);
    let wait = port(PortAnswer::DevicesSettled { op: op(99) });
    assert_eq!(refused(&mut shell, wait), Refusal::Unexpected);
}

#[test]
fn a_line_stands_after_the_messages_that_were_drawn_when_it_came() {
    let mut shell = with(vec![removed(1, 1)]);
    paged(&mut shell, None, page(8, 9));
    let line = devices(&shell).lines()[0];
    for (place, under) in [(5, true), (7, true), (8, false), (9, false)] {
        let stored = MessageKey::Stored(row(place));
        assert_eq!(line.is_under(stored, Some(at(place))), under, "{place}");
    }
    assert!(!line.is_under(MessageKey::Session(0), None));

    // One that comes later stands under those.
    let op = asked(&moved(&mut shell, wake()));
    moved(&mut shell, list(op, Ok(vec![removed(2, 1), added(3)])));
    let [old, new] = devices(&shell).lines() else {
        panic!("two lines");
    };
    let newest = MessageKey::Stored(row(9));
    assert!(!old.is_under(newest, Some(at(9))));
    assert!(new.is_under(newest, Some(at(9))));
}

#[test]
fn a_line_and_its_ending_change_neither_the_contact_nor_the_verified_mark() {
    let (mut shell, op) = opened();
    let (contacts, chats) = (shell.contacts.clone(), shell.chats.clone());
    moved(&mut shell, list(op, Ok(vec![removed(1, 1)])));
    let mut shell = rested(shell);
    let ending = press(&mut shell, 1);
    moved(&mut shell, end(ending, Ok(())));
    assert_eq!((&shell.contacts, &shell.chats), (&contacts, &chats));
}
