// SPDX-License-Identifier: AGPL-3.0-only
//! Where a chat draws the name, the avatar and the time of a message: the three
//! choices, what ends a group, what a screen reader still gets, and what the
//! hold of the view is told.

use pigeon_platform::utc_offset::UtcOffset;

use super::contact_devices::{chat as chat_with_devices, removed};
use super::conversation::{ada, chatting, own_messages, pending, read};
use super::{Run, say, sheet};
use crate::components::hold::{Added, NameMove};
use crate::model::shell::{Beside, Growth, MessageKey, PausedPlace, SendTicket, Shell};
use crate::port::chat::{Delivery, Direction, Line, MessageText, SendFault, Trust};
use crate::port::doubles::chat::{at, line, row, slice};
use crate::port::senders::SenderPlace::{self, Each, First, Last};
use crate::screens::shell::contact_devices::Row;
use crate::screens::shell::conversation::{PendingMark, Shown, run_place};
use crate::screens::shell::grouping::{Grouped, SenderLine, grouped};
use crate::test_probes::{declarations, escaped, rule_body, visible};
use crate::text::shell::chat as text;

/// A day in milliseconds.
const DAY_MS: u64 = 86_400_000;

/// How a message is drawn: its sender over the text, under it, or only for a
/// screen reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drawn {
    Over,
    Under,
    Spoken,
}
use Drawn::{Over, Spoken, Under};

/// Messages one minute apart, each with its place as its text, of the
/// `directions`.
fn talk(directions: &[Direction]) -> Vec<Line> {
    (0..)
        .zip(directions)
        .map(|(place, direction)| {
            let text = format!("m{place}.");
            line(place, *direction, &text, place * 60_000)
        })
        .collect()
}

/// The chat with Ada, holding `lines`, with the choice `place`.
fn chat(lines: Vec<Line>, place: SenderPlace) -> Shell {
    chatting(ada(Trust::NotVerified), read(lines)).with_senders(place)
}

/// The messages of `html`, each as the markup of its article.
fn articles(html: &str) -> Vec<&str> {
    html.split("<article")
        .skip(1)
        .map(|rest| rest.split("</article>").next().unwrap_or_default())
        .collect()
}

/// How each message of `html` is drawn. The avatar and the drawn line go
/// together, and each message says its sender once, before its text.
#[track_caller]
fn drawn(html: &str) -> Vec<Drawn> {
    articles(html)
        .into_iter()
        .map(|one| {
            let name = one.find("class=\"message-name\"").expect("the sender");
            let body = one.find("class=\"message-body").expect("the text");
            assert!(name < body, "{one}");
            assert_eq!(one.matches("class=\"message-name\"").count(), 1, "{one}");
            let spoken = one.contains("class=\"message-head for-assistive\"");
            assert_eq!(one.contains("avatar-40"), !spoken, "{one}");
            let kind = if one.contains("class=\"message-main tail\"") {
                Under
            } else if one.contains("class=\"message-main bare\"") {
                Spoken
            } else {
                assert!(one.contains("class=\"message-main\""), "{one}");
                Over
            };
            assert_eq!(kind == Spoken, spoken, "{one}");
            kind
        })
        .collect()
}

#[test]
fn the_sender_is_drawn_at_every_message_at_the_first_or_at_the_last_of_a_group() {
    use Direction::{Received, Sent};
    let one: &[Direction] = &[Received];
    let three = &[Received, Received, Received];
    let mixed = &[Received, Received, Sent, Received, Sent, Sent, Sent];
    for (place, directions, expected) in [
        (Each, one, vec![Over]),
        (First, one, vec![Over]),
        (Last, one, vec![Under]),
        (Each, three, vec![Over, Over, Over]),
        (First, three, vec![Over, Spoken, Spoken]),
        (Last, three, vec![Spoken, Spoken, Under]),
        (Each, mixed, vec![Over; 7]),
        (
            First,
            mixed,
            vec![Over, Spoken, Over, Over, Over, Spoken, Spoken],
        ),
        (
            Last,
            mixed,
            vec![Spoken, Under, Under, Under, Spoken, Spoken, Under],
        ),
    ] {
        let html = Run::at(chat(talk(directions), place)).html();
        assert_eq!(drawn(&html), expected, "{place:?}: {html}");
    }
}

#[test]
fn a_chat_with_no_choice_made_names_the_sender_at_the_last_message() {
    let lines = talk(&[Direction::Received; 2]);
    let shell = chatting(ada(Trust::NotVerified), read(lines));
    assert_eq!(drawn(&Run::at(shell).html()), [Spoken, Under]);
}

#[test]
fn another_day_ends_a_group_and_no_time_within_a_day_does() {
    let at = |place, time_ms| line(place, Direction::Received, "hola", time_ms);
    // The first two are almost a whole day apart.
    let lines = || vec![at(0, 0), at(1, DAY_MS - 1), at(2, DAY_MS)];
    let first = Run::at(chat(lines(), First)).html();
    assert_eq!(drawn(&first), [Over, Spoken, Over]);
    let last = Run::at(chat(lines(), Last)).html();
    assert_eq!(drawn(&last), [Spoken, Under, Under]);
}

#[test]
fn a_line_of_the_app_between_two_messages_ends_a_group() {
    // The line about the devices stands under the last of three messages. One
    // more message then comes under the line.
    for (place, expected) in [
        (First, [Over, Spoken, Spoken, Over]),
        (Last, [Spoken, Spoken, Under, Under]),
    ] {
        let mut run = Run::at(chat_with_devices(vec![removed(1, 1)]).with_senders(place));
        run.page.send_last_unnamed("visible", visible(true));
        let more = line(4, Direction::Received, "m4.", 9_000);
        run.page_comes(None, Ok(slice(vec![more])));
        let html = run.html();
        let device = html.find("class=\"chat-device\"").expect("the line");
        let new = html.find("m4.").expect("the new message");
        assert!(device < new, "{html}");
        assert_eq!(drawn(&html), expected, "{place:?}: {html}");
    }
}

#[test]
fn an_own_message_that_is_being_sent_is_of_the_group_of_the_own_ones_before_it() {
    let shell = pending(chat(talk(&[Direction::Sent; 2]), Last), 6, "going", None);
    assert_eq!(drawn(&Run::at(shell).html()), [Spoken, Spoken, Under]);
}

#[test]
fn a_message_that_was_not_sent_leaves_the_name_and_the_time_to_the_ones_before_it() {
    for (place, expected) in [
        (First, [Over, Spoken, Over]),
        (Last, [Spoken, Under, Under]),
    ] {
        let talked = chat(talk(&[Direction::Sent; 2]), place);
        let shell = pending(talked, 6, "refused", Some(SendFault::NotSent));
        let html = Run::at(shell).html();
        assert_eq!(drawn(&html), expected, "{place:?}: {html}");
        // The group of the two that were sent has a time that is drawn.
        let with_time = articles(&html)
            .into_iter()
            .filter(|one| one.contains("class=\"message-head\"") && one.contains("message-time"));
        assert_eq!(with_time.count(), 1, "{place:?}: {html}");
    }
}

#[test]
fn each_message_says_its_sender_and_its_time_in_every_choice() {
    use Direction::{Received, Sent};
    for place in SenderPlace::ALL {
        let html = Run::at(chat(talk(&[Received, Received, Sent, Sent]), place)).html();
        let messages = articles(&html);
        for (rank, name, clock) in [
            (0, "Ada", "00:00"),
            (1, "Ada", "00:01"),
            (2, "Sam Rivera", "00:02"),
            (3, "Sam Rivera", "00:03"),
        ] {
            let one = messages[rank];
            assert!(one.contains(&format!("<bdi>{name}</bdi>")), "{one}");
            let time = format!("<span class=\"message-time\">{clock}</span>");
            assert!(one.contains(&time), "{place:?}: {one}");
            assert!(!one.contains("aria-hidden=\"true\"><bdi>"), "{one}");
        }
    }
}

#[test]
fn the_state_of_each_own_message_is_said_in_every_choice() {
    let waits = escaped(&say(text::WAITING));
    for place in SenderPlace::ALL {
        let row = ada(Trust::NotVerified);
        let shell = own_messages(row, &[Delivery::Waiting; 3]).with_senders(place);
        let html = Run::at(shell).html();
        for one in articles(&html) {
            assert_eq!(one.matches(&waits).count(), 1, "{place:?}: {one}");
        }
    }
}

/// A row of the chat before the groups are made.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// A stored message that was there.
    Old(Direction),
    /// A stored message that came.
    New(Direction),
    /// A stored message that came, the first one of its day.
    NewDay(Direction),
    /// A message of the contact kept for this session, which was there.
    OldHere,
    /// A message of the contact kept for this session, which came.
    NewHere,
    /// An own message that was refused.
    Refused,
    /// An own message that is being sent.
    Sending,
    /// A line of the app.
    App,
}
use Kind::{App, New, NewDay, NewHere, Old, OldHere, Refused, Sending};

/// The message of `kind` at `rank`; `None` for a line of the app.
fn shown(kind: Kind, rank: u64) -> Option<Shown> {
    let stored = |direction, growth| Shown {
        key: MessageKey::Stored(row(rank)),
        pieces: 1,
        completed: false,
        growth,
        stored: Some((at(rank), row(rank))),
        direction,
        time_ms: Some(rank * 60_000),
        offset: UtcOffset::UTC,
        first_of_day: false,
        fresh: None,
        text: MessageText::new("hola".to_owned()),
        mark: None,
        pending: None,
        delete: None,
        no_retry: false,
        paused: PausedPlace::Other,
        beside: Beside::Nothing,
    };
    let not_stored = |key, direction, growth, pending| Shown {
        key,
        stored: None,
        time_ms: None,
        pending,
        ..stored(direction, growth)
    };
    let here = |growth| not_stored(MessageKey::Session(rank), Direction::Received, growth, None);
    let ticket = SendTicket::new(rank);
    let own = |mark| {
        let key = MessageKey::Pending(ticket);
        not_stored(key, Direction::Sent, Growth::None, Some(mark))
    };
    Some(match kind {
        Old(direction) => stored(direction, Growth::None),
        New(direction) => stored(direction, Growth::Whole),
        NewDay(direction) => Shown {
            first_of_day: true,
            ..stored(direction, Growth::Whole)
        },
        OldHere => here(Growth::None),
        NewHere => here(Growth::Whole),
        Refused => own(PendingMark::Failed(SendFault::NotSent, ticket)),
        Sending => own(PendingMark::Sending),
        App => return None,
    })
}

/// The groups of the rows `kinds`, with the sender at `place`.
fn groups(kinds: &[Kind], place: SenderPlace) -> Vec<Option<Grouped>> {
    let all: Vec<Option<Shown>> = (0..)
        .zip(kinds)
        .map(|(rank, kind)| shown(*kind, rank))
        .collect();
    let messages: Vec<Shown> = all.iter().flatten().cloned().collect();
    let mut rank = 0;
    let rows: Vec<_> = all
        .into_iter()
        .map(|one| match one {
            Some(one) => {
                let run = run_place(&messages, rank);
                rank += 1;
                Row::Message((one, run))
            }
            None => Row::Unread,
        })
        .collect();
    grouped(&rows, place)
}

/// What each run did to a name beside it: the rank of the last message of the
/// run, what it did, and the rank of the message whose drawn name is measured.
#[track_caller]
fn moves(kinds: &[Kind], place: SenderPlace) -> Vec<(usize, NameMove, usize)> {
    let groups = groups(kinds, place);
    let ranked = || groups.iter().enumerate();
    let measured: Vec<usize> = ranked()
        .filter(|(_, group)| group.is_some_and(|group| group.measured.is_some()))
        .map(|(rank, _)| rank)
        .collect();
    let moved: Vec<(usize, NameMove)> = ranked()
        .filter_map(|(rank, group)| Some((rank, group.as_ref()?.name?)))
        .collect();
    assert_eq!(moved.len(), measured.len(), "{kinds:?} {place:?}");
    for rank in &measured {
        let sender = groups[*rank].map(|group| group.sender);
        assert_ne!(sender, Some(SenderLine::Spoken), "{kinds:?} {place:?}");
    }
    moved
        .into_iter()
        .zip(measured)
        .map(|((rank, name), at)| (rank, name, at))
        .collect()
}

#[test]
fn a_run_says_what_it_did_to_the_name_of_the_message_before_it_and_of_the_one_after_it() {
    use Direction::{Received, Sent};
    use NameMove::{Come, Gone};
    let none = Vec::new;
    for (kinds, first, last) in [
        // It comes after a message of the same sender, or of the other one.
        (
            vec![Old(Received), New(Received)],
            none(),
            vec![(1, Gone, 1)],
        ),
        (
            vec![Old(Received), New(Received), New(Received)],
            none(),
            vec![(2, Gone, 2)],
        ),
        (
            vec![Old(Received), New(Received), New(Sent)],
            none(),
            vec![(2, Gone, 1)],
        ),
        (vec![Old(Sent), New(Received)], none(), none()),
        (vec![Old(Received), NewDay(Received)], none(), none()),
        (vec![New(Received)], none(), none()),
        // It comes over an own message that was refused: that one was of no
        // group with the sent one before it.
        (vec![Old(Sent), New(Received), Refused], none(), none()),
        // It comes over one of the same sender that has no time.
        (
            vec![Old(Received), New(Received), OldHere],
            none(),
            vec![(1, Gone, 1)],
        ),
        // It parts an own message that is being sent from the one before it.
        (
            vec![Old(Sent), New(Received), Sending],
            vec![(1, Come, 2)],
            vec![(1, Come, 0)],
        ),
        // It joins them, or they stay joined.
        (
            vec![Old(Received), New(Sent), Sending],
            vec![(1, Gone, 1)],
            none(),
        ),
        (vec![Old(Sent), New(Sent), Sending], none(), none()),
        // A line of the app stands before it, or after it.
        (vec![Old(Received), App, New(Received)], none(), none()),
        (
            vec![Old(Received), New(Received), App],
            none(),
            vec![(1, Gone, 1)],
        ),
        // Two runs, each with its own.
        (
            vec![Old(Received), New(Received), OldHere, NewHere],
            none(),
            vec![(1, Gone, 1), (3, Gone, 3)],
        ),
        (
            vec![Old(Sent), New(Received), NewHere, Sending],
            vec![(2, Come, 3)],
            vec![(1, Come, 0)],
        ),
        // Nothing came.
        (vec![Old(Received), Old(Received), Sending], none(), none()),
    ] {
        assert_eq!(moves(&kinds, First), first, "{kinds:?}");
        assert_eq!(moves(&kinds, Last), last, "{kinds:?}");
        assert_eq!(moves(&kinds, Each), none(), "{kinds:?}");
    }
}

#[test]
fn the_name_that_is_measured_is_the_one_for_the_run_that_moved_it() {
    let two = [
        Old(Direction::Sent),
        New(Direction::Received),
        NewHere,
        Sending,
    ];
    for (place, rank, run) in [(Last, 0, Added::Stored), (First, 3, Added::Session)] {
        let measured = groups(&two, place)[rank].and_then(|group| group.measured);
        assert_eq!(measured, Some(run), "{place:?}");
    }
}

/// The page that holds the view over `shell`: one message of Ada came while the
/// end was out of view, and is drawn when it is back.
fn held_page(shell: Shell) -> String {
    let mut run = Run::at(shell);
    run.page.send_last_unnamed("visible", visible(false));
    let new = line(2, Direction::Received, "m2.", 120_000);
    run.page_comes(None, Ok(slice(vec![new])));
    assert!(!run.html().contains("m2."), "it waits");
    run.page.send_last_unnamed("visible", visible(true));
    run.page.redraw();
    let html = run.html();
    assert!(html.contains("m2."), "{html}");
    html
}

/// The classes of the size of what was added in `html`, beside those of the run.
fn size_of_the_added(html: &str) -> &str {
    let (_, size) = html
        .split_once("<div class=\"added-size stored")
        .unwrap_or_else(|| panic!("the view is not held: {html}"));
    size.split('"').next().unwrap_or_default().trim()
}

#[test]
fn the_page_says_that_a_name_went_or_came_and_marks_the_line_that_is_as_high() {
    use Direction::{Received, Sent};
    // An own message is being sent under the two own ones.
    let sending = [Sent; 2];
    for (before, place, size, measured) in [
        ([Received; 2], Last, "name-gone", Some("m2.")),
        ([Received, Sent], Last, "", None),
        ([Received; 2], First, "", None),
        ([Received; 2], Each, "", None),
        (sending, Last, "name-come", Some("m1.")),
        (sending, First, "name-come", Some("going")),
        (sending, Each, "", None),
    ] {
        let mut shell = chat(talk(&before), place);
        if before == sending {
            shell = pending(shell, 6, "going", None);
        }
        let html = held_page(shell);
        assert_eq!(size_of_the_added(&html), size, "{html}");
        let marked: Vec<&str> = articles(&html)
            .into_iter()
            .filter(|one| one.contains("class=\"message-head stored-name\""))
            .collect();
        assert_eq!(marked.len(), usize::from(measured.is_some()), "{html}");
        for (one, text) in marked.iter().zip(measured) {
            assert!(one.contains(text), "{one}");
        }
    }
}

#[test]
fn the_sheet_puts_the_sender_under_the_text_and_measures_the_name_that_went_or_came() {
    let sheet = sheet();
    for (selector, rule) in [
        (
            ".message-main.tail > .message-body, .message-main.tail > .cut-note",
            "order: -1",
        ),
        (
            ".message:has(> .message-main.tail) > .avatar",
            "align-self: flex-end",
        ),
        // The avatar, 40px, and the gap beside it, 14px.
        (".message-main.bare", "margin-inline-start: 54px"),
        (".avatar-40", "width: 40px"),
        (".message", "gap: 14px"),
        // The gap beside the line of the name.
        (".message-main", "gap: 4px"),
        (".message-head", "margin: 0"),
        (".message-head.stored-name", "anchor-name: --stored-name"),
        (".message-head.session-name", "anchor-name: --session-name"),
        (
            ".added-size.stored.name-gone + .added-step",
            "height: calc(anchor-size(--added-size height) - anchor-size(--stored-name height) - 4px)",
        ),
        (
            ".added-size.stored.name-come + .added-step",
            "height: calc(anchor-size(--added-size height) + anchor-size(--stored-name height) + 4px)",
        ),
        (
            ".added-size.session.name-gone + .added-step",
            "height: calc(anchor-size(--added-size height) - anchor-size(--session-name height) - 4px)",
        ),
        (
            ".added-size.session.name-come + .added-step",
            "height: calc(anchor-size(--added-size height) + anchor-size(--session-name height) + 4px)",
        ),
    ] {
        let body = rule_body(&sheet, selector).unwrap_or_else(|| panic!("no rule {selector}"));
        assert!(
            declarations(&body).iter().any(|one| one == rule),
            "{selector}: {body}"
        );
    }
}
