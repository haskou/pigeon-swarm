// SPDX-License-Identifier: AGPL-3.0-only
//! The lines about the devices of a contact in the page: their words, their
//! place, their button, where the focus goes and what is never read aloud.

use std::cell::Cell;
use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::UtcOffset;

use super::conversation::{ada, chatting, every_state, read};
use super::stream::region;
use super::{
    ChatHandle, CopyKeys, NowHandle, OffsetHandle, Run, ShellView, held, now, said_clock, said_day,
    sheet, with_names,
};
use crate::model::first_run::{Event, FirstRun, NoticesEvent};
use crate::model::shell::{
    Conversation, Op, Outcome, PortAnswer, SETTLED_AFTER, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::DeviceLineKind::{Added, Removed};
use crate::port::chat::{
    ChatBackend, ChatEvent, DeviceLine, DeviceLineId, DeviceLinesFault, Direction, Line, NotEnded,
    Trust,
};
use crate::port::doubles::chat::{ChatCall, ChatDouble, ChatScript, device_line, key, line, slice};
use crate::port::doubles::in_account;
use crate::port::first_run::Tier;
use crate::port::notices::{NotRead, OwnChanges};
use crate::screens::notices::tests::{UnderNotices, added as own_added, open_on, open_with};
use crate::screens::notices::{NOTICES_ROOT, NoticeControl};
use crate::screens::shell::handlers::{device_line_form, row_form};
use crate::test_probes::{Page, catalogue, declarations, escaped, rule_body};
use crate::text::arguments::Counted;
use crate::text::first_run::start_line::StartLine;
use crate::text::shell::contact_devices as text;
use crate::text::{Key, KeyInfo, Language, NoArgs, Texts};

/// The two languages of the client.
const LANGUAGES: [Language; 2] = [Language::ENGLISH, Language::SPANISH];

/// 12 November 2026, 09:05 UTC, in seconds: when a removal was seen.
const REMOVED_AT: u64 = 1_794_474_300;
/// One hour later: when an addition was seen.
const ADDED_AT: u64 = REMOVED_AT + 3_600;

fn words_of(language: Language) -> Texts {
    Texts::new(catalogue().0, language)
}

/// `key` with `count` in `language`, as the page draws it.
fn counted(key: Key<Counted>, count: u64, language: Language) -> String {
    escaped(words_of(language).words(key, &Counted { count }).as_str())
}

/// `key` in `language`, as the page draws it.
fn plain(key: Key<NoArgs>, language: Language) -> String {
    escaped(words_of(language).plain(key).as_str())
}

/// Messages of Ada at the places from `first` to `last`.
fn lines(first: u64, last: u64) -> Vec<Line> {
    (first..=last)
        .map(|place| {
            line(
                place,
                Direction::Received,
                &format!("m{place}."),
                1_000 + place,
            )
        })
        .collect()
}

fn removed(id: u64, count: u32) -> DeviceLine {
    device_line(id, Removed, count, Some(REMOVED_AT))
}

fn added(id: u64, count: u32) -> DeviceLine {
    device_line(id, Added, count, Some(ADDED_AT))
}

/// The answer of a list.
type Listed = Result<Vec<DeviceLine>, DeviceLinesFault>;

/// Applies `event`, which must be taken, and gives its effect.
#[track_caller]
fn moved(shell: &mut Shell, event: ShellEvent) -> ShellEffect {
    match shell.apply(event) {
        Outcome::Moved(effect) => effect,
        Outcome::Refused(refusal) => panic!("refused: {refusal:?}"),
    }
}

/// `shell` after a list that gave `answer`.
#[track_caller]
fn listed(mut shell: Shell, answer: Listed) -> Shell {
    let wake = ShellEvent::Runtime(ChatEvent::ContactDevicesChanged);
    let ShellEffect::ListContactDevices { op, .. } = moved(&mut shell, wake) else {
        panic!("no list was asked for");
    };
    answered(shell, op, answer)
}

/// `shell` after the list `op` gave `answer`.
fn answered(mut shell: Shell, op: Op, answer: Listed) -> Shell {
    let answer = PortAnswer::ContactDevicesListed { op, answer };
    moved(&mut shell, ShellEvent::Port(answer));
    shell
}

/// The chat with Ada, whose keys are `trust`, with three messages, after a list
/// that gave `answer`.
fn chat_with(trust: Trust, answer: Listed) -> Shell {
    listed(chatting(ada(trust), read(lines(1, 3))), answer)
}

/// The chat with Ada after a list that gave `lines`.
fn chat(lines: Vec<DeviceLine>) -> Shell {
    chat_with(Trust::NotVerified, Ok(lines))
}

/// `shell` after its wait.
fn rested(mut shell: Shell) -> Shell {
    let op = shell.devices_wait().expect("a wait");
    let over = PortAnswer::DevicesSettled { op };
    moved(&mut shell, ShellEvent::Port(over));
    shell
}

/// `shell` after "Got it" on the line drawn with `id`, and the ending that runs.
#[track_caller]
fn pressed(mut shell: Shell, id: u64) -> (Shell, Op) {
    let press = UserEvent::DeviceLineSeen(DeviceLineId::new(id));
    let effect = moved(&mut shell, ShellEvent::User(press));
    let ShellEffect::EndContactDevices { op, .. } = effect else {
        panic!("no ending: {effect:?}");
    };
    (shell, op)
}

/// `shell` after the ending `op` gave `answer`, and the list that follows it.
#[track_caller]
fn ended(mut shell: Shell, op: Op, answer: Result<(), NotEnded>) -> (Shell, Op) {
    let answer = PortAnswer::ContactDevicesEnded { op, answer };
    let effect = moved(&mut shell, ShellEvent::Port(answer));
    let ShellEffect::ListContactDevices { op, .. } = effect else {
        panic!("no list: {effect:?}");
    };
    (shell, op)
}

/// Both lines, and the ending of the removal was not saved: the list after it
/// runs.
fn not_saved() -> (Shell, Op) {
    let (shell, op) = pressed(rested(chat(vec![removed(1, 1), added(2, 1)])), 1);
    ended(shell, op, Err(NotEnded))
}

/// The states of a chat that this file is about, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let both = || chat(vec![removed(1, 1), added(2, 1)]);
    let (failed, relist) = not_saved();
    let (one_left, _) = {
        let (shell, op) = pressed(rested(both()), 1);
        ended(shell, op, Ok(()))
    };
    let (none_left, _) = {
        let (shell, op) = pressed(rested(chat(vec![removed(1, 1)])), 1);
        ended(shell, op, Ok(()))
    };
    let again = || Ok(vec![removed(3, 1), added(4, 1)]);
    vec![
        ("a device removed", chat(vec![removed(1, 1)])),
        ("two devices removed", chat(vec![removed(1, 2)])),
        ("a device added", chat(vec![added(1, 1)])),
        ("two devices added", chat(vec![added(1, 2)])),
        ("removed and added", both()),
        ("the buttons are ready", rested(both())),
        ("an ending runs", pressed(rested(both()), 1).0),
        ("not saved", failed.clone()),
        (
            "not saved, listed again",
            rested(answered(failed.clone(), relist, again())),
        ),
        (
            "not saved, not read",
            answered(failed, relist, Err(DeviceLinesFault::NotRead)),
        ),
        ("ended, one line left", one_left),
        ("ended, no line left", none_left),
        (
            "not read",
            chat_with(Trust::NotVerified, Err(DeviceLinesFault::NotRead)),
        ),
        (
            "not read, two lines",
            listed(rested(both()), Err(DeviceLinesFault::NotRead)),
        ),
    ]
    .into_iter()
    .map(|(name, shell): (&str, Shell)| (name.to_owned(), shell))
    .collect()
}

/// The blocks about devices in `html`, in the order of the page.
fn blocks(html: &str) -> Vec<&str> {
    html.split("<div class=\"chat-device\">")
        .skip(1)
        .map(|block| block.split("<article").next().unwrap_or_default())
        .map(|block| block.split("class=\"end-mark\"").next().unwrap_or_default())
        .collect()
}

/// The start tags of the "Got it" buttons of `html` in `language`.
fn buttons(html: &str, language: Language) -> Vec<&str> {
    let label = plain(text::CLOSE, language);
    html.split("<button")
        .skip(1)
        .filter_map(|button| button.split_once('>'))
        .filter(|(_, rest)| rest.starts_with(&label))
        .map(|(tag, _)| tag)
        .collect()
}

/// The start tags of the open chat that ask for the focus, with the text after
/// each.
fn focused(html: &str) -> Vec<(&str, &str)> {
    let (_, chat) = html.split_once("class=\"chat-head\"").expect("the chat");
    chat.split('<')
        .filter(|tag| tag.contains("autofocus=true"))
        .filter_map(|tag| tag.split_once('>'))
        .collect()
}

/// The text of each paragraph of `block`.
fn paragraphs(block: &str) -> Vec<&str> {
    block
        .split("<p ")
        .skip(1)
        .filter_map(|one| one.split_once('>'))
        .filter_map(|(_, rest)| rest.split_once("</p>"))
        .map(|(words, _)| words)
        .collect()
}

#[test]
fn a_removal_says_that_messages_are_not_accepted_and_when_it_was_seen() {
    for (language, one, two) in [
        (
            Language::ENGLISH,
            [
                "A device was removed from this person’s account.",
                "Messages from that device are no longer accepted here.",
                "Seen on this device on",
            ],
            [
                "2 devices were removed from this person’s account.",
                "Messages from those devices are no longer accepted here.",
                "The last removal was seen on this device on",
            ],
        ),
        (
            Language::SPANISH,
            [
                "Se quitó un dispositivo de la cuenta de esta persona.",
                "Aquí ya no se aceptan mensajes de ese dispositivo.",
                "Visto en este dispositivo el",
            ],
            [
                "Se quitaron 2 dispositivos de la cuenta de esta persona.",
                "Aquí ya no se aceptan mensajes de esos dispositivos.",
                "La última retirada se vio en este dispositivo el",
            ],
        ),
    ] {
        for (count, [first, after, seen]) in [(1, one), (2, two)] {
            let html = Run::speaking(chat(vec![removed(1, count)]), language).html();
            let blocks = blocks(&html);
            let [block] = blocks.as_slice() else {
                panic!("{html}");
            };
            let said = paragraphs(block);
            assert_eq!(said[..2], [escaped(first), escaped(after)], "{block}");
            assert!(said[2].starts_with(&escaped(seen)), "{block}");
            assert_eq!(said.len(), 3, "{block}");
            assert_eq!(buttons(block, language).len(), 1, "{block}");
        }
    }
}

#[test]
fn an_addition_says_only_that_and_when_it_was_seen() {
    for (language, one, two) in [
        (
            Language::ENGLISH,
            [
                "A device was added to this person’s account.",
                "Seen on this device on",
            ],
            [
                "2 devices were added to this person’s account.",
                "The last addition was seen on this device on",
            ],
        ),
        (
            Language::SPANISH,
            [
                "Se añadió un dispositivo a la cuenta de esta persona.",
                "Visto en este dispositivo el",
            ],
            [
                "Se añadieron 2 dispositivos a la cuenta de esta persona.",
                "La última incorporación se vio en este dispositivo el",
            ],
        ),
    ] {
        for (count, [first, seen]) in [(1, one), (2, two)] {
            let html = Run::speaking(chat(vec![added(1, count)]), language).html();
            let blocks = blocks(&html);
            let said = paragraphs(blocks.first().expect("a line"));
            assert_eq!(said[0], escaped(first));
            assert!(said[1].starts_with(&escaped(seen)), "{said:?}");
            assert_eq!((blocks.len(), said.len()), (1, 2));
        }
    }
}

#[test]
fn the_time_is_the_local_one_and_a_line_with_no_time_has_no_sentence_about_it() {
    let zone = UtcOffset::from_seconds(2 * 3_600).expect("a zone");
    let html = Run::at_in_zone(chat(vec![removed(1, 1)]), zone).html();
    let ms = REMOVED_AT * 1_000;
    let seen = format!(
        "Seen on this device on {}, {}",
        said_day(ms, zone),
        said_clock(ms, zone)
    );
    assert!(html.contains(&seen), "{seen}: {html}");

    let html = Run::at(chat(vec![device_line(1, Removed, 1, None)])).html();
    let blocks = blocks(&html);
    assert_eq!(paragraphs(blocks[0]).len(), 2, "{html}");
}

#[test]
fn two_lines_have_a_button_each_that_its_own_sentence_describes_and_none_draws_nothing() {
    let html = Run::at(rested(chat(vec![removed(1, 1), added(2, 1)]))).html();
    let blocks = blocks(&html);
    let [first, second] = blocks.as_slice() else {
        panic!("{html}");
    };
    for (block, key, id, form) in [
        (first, text::REMOVED, "devices-removed-said", Removed),
        (second, text::ADDED, "devices-added-said", Added),
    ] {
        let said = counted(key, 1, Language::ENGLISH);
        assert_eq!(paragraphs(block)[0], said);
        let buttons = buttons(block, Language::ENGLISH);
        assert_eq!(buttons.len(), 1, "{block}");
        let described = format!("aria-describedby=\"{id}\"");
        assert!(buttons[0].contains(&described), "{block}");
        let form = format!("form=\"{}\"", device_line_form(form));
        assert!(buttons[0].contains(&form), "{block}");
    }
    let none = Run::at(chat(Vec::new())).html();
    assert!(!none.contains("chat-device"), "{none}");
}

#[test]
fn a_list_that_was_not_read_is_one_line_at_the_end_with_no_button() {
    for (language, said) in [
        (
            Language::ENGLISH,
            "Pigeon Swarm could not read the changes to the devices of this person’s account. A \
             device may have been removed or added.",
        ),
        (
            Language::SPANISH,
            "Pigeon Swarm no pudo leer los cambios en los dispositivos de la cuenta de esta \
             persona. Puede que se haya quitado o añadido alguno.",
        ),
    ] {
        let not_read = chat_with(Trust::NotVerified, Err(DeviceLinesFault::NotRead));
        let html = Run::speaking(not_read, language).html();
        let blocks = blocks(&html);
        let [block] = blocks.as_slice() else {
            panic!("{html}");
        };
        assert_eq!(paragraphs(block), [escaped(said)]);
        assert!(!block.contains("<button"), "{block}");
        let place = |one: &str| html.find(one).unwrap_or_else(|| panic!("{one}: {html}"));
        let order = ["m3.", "chat-device", "end-mark"].map(place);
        assert!(order.is_sorted(), "{order:?}");
    }
    // The lines before it stay, with their buttons off.
    let both = rested(chat(vec![removed(1, 1), added(2, 1)]));
    let html = Run::at(listed(both, Err(DeviceLinesFault::NotRead))).html();
    assert_eq!(blocks(&html).len(), 3, "{html}");
    let buttons = buttons(&html, Language::ENGLISH);
    assert_eq!(buttons.len(), 2, "{html}");
    assert!(buttons.iter().all(|tag| tag.contains("disabled=true")));
}

#[test]
fn a_line_stands_under_the_messages_that_were_there_when_it_came() {
    let mut run = Run::at(chat(vec![removed(1, 1)]));
    run.apply(ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(lines(4, 4))),
    }));
    let html = run.html();
    let place = |one: &str| html.find(one).unwrap_or_else(|| panic!("{one}: {html}"));
    let order = ["m3.", "chat-device", "m4."].map(place);
    assert!(order.is_sorted(), "{order:?}");
}

#[test]
fn an_ending_that_was_not_saved_is_said_at_its_line_and_describes_its_button() {
    for (language, said) in [
        (
            Language::ENGLISH,
            "This was not saved, so the line stays. Try again.",
        ),
        (
            Language::SPANISH,
            "No se ha guardado, así que la línea sigue aquí. Inténtalo de nuevo.",
        ),
    ] {
        let html = Run::speaking(not_saved().0, language).html();
        assert_eq!(html.matches(&escaped(said)).count(), 1, "{html}");
        let blocks = blocks(&html);
        assert_eq!(paragraphs(blocks[0]).last(), Some(&escaped(said).as_str()));
        let button = buttons(blocks[0], language)[0];
        let ids = "aria-describedby=\"devices-removed-said devices-removed-trouble\"";
        assert!(button.contains(ids), "{button}");
        // The sentence stands before the button, so Tab goes from it to there.
        let place = |one: &str| blocks[0].find(one).expect("in the line");
        assert!(place("chat-device-trouble") < place("<button"));
    }
}

#[test]
fn no_button_of_a_line_ever_asks_for_the_focus_and_one_sentence_or_the_message_box_does() {
    for language in LANGUAGES {
        for (name, shell) in states() {
            let after_a_press = [
                "not saved",
                "not saved, listed again",
                "not saved, not read",
                "ended, one line left",
                "ended, no line left",
            ]
            .contains(&name.as_str());
            let html = Run::speaking(shell, language).html();
            for button in buttons(&html, language) {
                assert!(!button.contains("autofocus=true"), "{name}: {button}");
            }
            let focused = focused(&html);
            assert_eq!(focused.len(), usize::from(after_a_press), "{name}: {html}");
            for (tag, _) in focused {
                let sentence = tag.starts_with("p ") && tag.contains("tabindex=\"-1\"");
                let box_after_the_last = name == "ended, no line left";
                assert_eq!(!sentence, box_after_the_last, "{name}: {tag}");
            }
        }
    }
}

#[test]
fn the_focus_goes_to_the_sentence_that_says_what_the_press_came_to() {
    let language = Language::ENGLISH;
    let removal_left = counted(text::ADDED, 1, language);
    for (name, said) in [
        ("not saved", plain(text::CLOSE_FAILED, language)),
        (
            "not saved, listed again",
            plain(text::CLOSE_FAILED, language),
        ),
        ("not saved, not read", plain(text::UNREAD, language)),
        ("ended, one line left", removal_left),
    ] {
        let (_, shell) = states()
            .into_iter()
            .find(|(one, _)| one == name)
            .expect("a state");
        let html = Run::at(shell).html();
        assert_eq!(focused(&html)[0].1, said, "{name}");
    }
}

/// The attribute with the id that takes the focus when an element that has the
/// focus leaves the page.
const FOCUS_AFTER: &str = "data-focus-after";

/// The page script goes by this. It was looked at with real keys in a window on
/// `WebKitGTK`.
#[test]
fn a_got_it_that_goes_with_the_focus_names_the_first_sentence_of_its_line() {
    for language in LANGUAGES {
        for (name, shell) in states() {
            let html = Run::speaking(shell, language).html();
            let blocks = blocks(&html);
            for button in buttons(&html, language) {
                let (_, after) = button
                    .split_once(&format!("{FOCUS_AFTER}=\""))
                    .unwrap_or_else(|| panic!("{name}: {button}"));
                let id = after.split('"').next().expect("an id");
                let own = blocks.iter().find(|block| block.contains(button));
                let own = own.unwrap_or_else(|| panic!("{name}: no line of {button}"));
                let sentence = own.split("<p ").nth(1).expect("the first sentence");
                let (tag, _) = sentence.split_once('>').expect("its tag");
                assert!(tag.contains(&format!("id=\"{id}\"")), "{name}: {tag}");
                assert!(tag.contains("tabindex=\"-1\""), "{name}: {tag}");
                assert_eq!(html.matches(&format!("id=\"{id}\"")).count(), 1, "{name}");
            }
        }
    }
}

#[test]
fn no_other_control_of_the_shell_names_what_takes_the_focus_after_it() {
    let mut named = 0;
    for (name, shell) in every_state() {
        let html = Run::at(shell).html();
        let got_it = buttons(&html, Language::ENGLISH).len();
        assert_eq!(html.matches(FOCUS_AFTER).count(), got_it, "{name}");
        named += got_it;
    }
    assert!(named > 0, "no state has a line");
}

/// The start of the chat with Ada in a page whose list gives `lines`, opened by
/// a press on its row.
fn opened(lines: Vec<DeviceLine>) -> Run {
    let script = ChatScript {
        page: Ok(slice(self::lines(1, 3))),
        contact_devices: Ok(lines),
        ..held()
    };
    let mut start = super::open_with_two();
    start.chats.rows = vec![crate::port::doubles::chat::chat_row(
        ada(Trust::NotVerified),
        Direction::Received,
        "m3.",
        1_003,
    )];
    let mut run = Run::with(start, script, Some(Tier::SystemLogin));
    assert!(run.page.submit(&row_form(0), &[]));
    idle(&mut run);
    run
}

/// Lets the page do what it does when nothing has to be drawn: a wait starts
/// then, and goes on when its time is over.
fn idle(run: &mut Run) {
    for _ in 0..3 {
        run.page.change(|| {});
    }
}

/// The calls of the page about the devices of a contact.
fn device_calls(run: &Run) -> Vec<ChatCall> {
    let is_one = |call: &ChatCall| {
        matches!(
            call,
            ChatCall::ContactDevices(_) | ChatCall::EndContactDevices(_)
        )
    };
    run.chat.calls().into_iter().filter(is_one).collect()
}

#[test]
fn got_it_works_after_the_wait_ends_the_drawn_number_and_the_changes_are_listed_again() {
    let mut run = opened(vec![removed(5, 1)]);
    let list = ChatCall::ContactDevices(key(1));
    assert_eq!(device_calls(&run), std::slice::from_ref(&list));
    assert!(run.chat.calls().contains(&ChatCall::Pause(SETTLED_AFTER)));
    // Before the wait is over there is no form: no press can reach the model.
    assert!(
        !run.page.shows_id(device_line_form(Removed)),
        "{}",
        run.html()
    );
    let early = buttons(&run.html(), Language::ENGLISH)[0].to_owned();
    assert!(early.contains("type=\"button\"") && early.contains("aria-disabled=\"true\""));

    run.chat.end_the_pause();
    idle(&mut run);
    assert!(
        run.page.shows_id(device_line_form(Removed)),
        "{}",
        run.html()
    );
    // The end of a wait asks for no focus.
    assert_eq!(focused(&run.html()), []);
    run.chat
        .rewrite(|script| script.contact_devices = Ok(Vec::new()));
    assert!(run.page.submit(device_line_form(Removed), &[]));
    idle(&mut run);
    let end = ChatCall::EndContactDevices(DeviceLineId::new(5));
    assert_eq!(device_calls(&run), [list.clone(), end, list]);
    assert!(!run.html().contains("chat-device"), "{}", run.html());
}

#[test]
fn a_quit_ends_no_line() {
    let mut run = opened(vec![removed(5, 1)]);
    run.chat.end_the_pause();
    idle(&mut run);
    assert!(run.page.shows_id(device_line_form(Removed)));
    let log = run.chat.call_log();
    let before = log.borrow().len();
    drop(run);
    let is_end = |call: &ChatCall| matches!(call, ChatCall::EndContactDevices(_));
    assert!(!log.borrow().iter().any(is_end));
    assert_eq!(log.borrow().len(), before);
}

#[test]
fn a_failure_twice_in_a_row_draws_two_elements_and_each_takes_the_focus() {
    let mut run = opened(vec![removed(5, 1)]);
    run.chat
        .rewrite(|script| script.devices_ended = Err(NotEnded));
    let mut elements = Vec::new();
    for _ in 0..2 {
        run.chat.end_the_pause();
        idle(&mut run);
        assert!(run.page.submit(device_line_form(Removed), &[]));
        idle(&mut run);
        elements.push(run.page.element("devices-removed-trouble"));
        let html = run.html();
        let said = plain(text::CLOSE_FAILED, Language::ENGLISH);
        assert_eq!(focused(&html).len(), 1, "{html}");
        assert_eq!(focused(&html)[0].1, said, "{html}");
    }
    assert_ne!(elements[0], elements[1]);
}

#[test]
fn the_sentence_with_the_focus_stays_the_same_element_when_the_button_is_drawn_anew() {
    let (shell, relist) = not_saved();
    let mut run = Run::at(shell);
    let id = "devices-removed-trouble";
    let before = run.page.element(id);
    let answer = Ok(vec![removed(3, 1), added(4, 1)]);
    let listed = PortAnswer::ContactDevicesListed { op: relist, answer };
    run.apply(ShellEvent::Port(listed));
    run.chat.end_the_pause();
    idle(&mut run);
    assert!(
        run.page.shows_id(device_line_form(Removed)),
        "{}",
        run.html()
    );
    assert_eq!(run.page.element(id), before);
}

#[test]
fn a_wake_and_a_new_message_move_no_focus_and_the_wake_is_not_read_aloud() {
    let mut run = opened(vec![removed(5, 1)]);
    let two = vec![removed(6, 2), added(7, 1)];
    run.chat.rewrite(|script| script.contact_devices = Ok(two));
    run.apply(ShellEvent::Runtime(ChatEvent::ContactDevicesChanged));
    assert_eq!(focused(&run.html()), []);
    assert_eq!(region(&run.html()), "");
    let mut run = Run::at(rested(chat(vec![removed(5, 1)])));
    run.apply(ShellEvent::Port(PortAnswer::PageLoaded {
        with: key(1),
        older: None,
        answer: Ok(slice(lines(4, 4))),
    }));
    assert!(run.html().contains("m4."), "{}", run.html());
    assert_eq!(focused(&run.html()), []);
}

#[test]
fn no_line_is_in_the_status_region_and_none_has_a_region_of_its_own() {
    for language in LANGUAGES {
        for (name, shell) in states() {
            let html = Run::speaking(shell, language).html();
            assert_eq!(region(&html), "", "{name}: {html}");
            for block in blocks(&html) {
                for spoken in ["role=", "aria-live"] {
                    assert!(!block.contains(spoken), "{name}: {block}");
                }
            }
        }
    }
}

#[test]
fn the_words_claim_neither_who_did_it_nor_that_messages_were_read_nor_that_a_contact_is_safe() {
    let english = [
        " by ", "safe", "secure", "verif", "trust", "owner", " read ", " he ", " they ",
    ];
    let spanish = [
        "por ", "segur", "verific", "confia", "propiet", "leíd", "leyó", "ella", "ellos",
    ];
    for (language, claims) in LANGUAGES.into_iter().zip([english, spanish]) {
        let mut said = vec![
            plain(text::CLOSE, language),
            plain(text::CLOSE_FAILED, language),
        ];
        for key in [
            text::REMOVED,
            text::REMOVED_TEXT,
            text::REMOVED_SEEN,
            text::ADDED,
            text::ADDED_SEEN,
        ] {
            said.extend([1, 2].map(|count| counted(key, count, language)));
        }
        // It says that the app could not read the changes: no message was read.
        let unread = plain(text::UNREAD, language);
        said.push(unread.replace("could not read the changes", ""));
        // Every message of the group is looked at.
        let keys: &[KeyInfo] = text::ALL;
        assert_eq!(keys.len(), 8);
        for one in said {
            let lower = format!(" {} ", one.to_lowercase());
            for claim in claims {
                assert!(!lower.contains(claim), "{claim}: {one}");
            }
        }
    }
}

#[test]
fn the_head_of_the_chat_and_the_verified_mark_are_as_before_the_line() {
    let head = |html: &str| {
        let (_, chat) = html.split_once("class=\"chat-head\"").expect("the chat");
        let (head, _) = chat.split_once("class=\"chat-lines\"").expect("its lines");
        head.to_owned()
    };
    for trust in [
        Trust::Verified,
        Trust::NotVerified,
        Trust::KeysChangedVerified,
    ] {
        let none = Run::at(chat_with(trust, Ok(Vec::new()))).html();
        for answer in [
            Ok(vec![removed(1, 1), added(2, 1)]),
            Err(DeviceLinesFault::NotRead),
        ] {
            let html = Run::at(chat_with(trust, answer)).html();
            assert!(html.contains("chat-device"), "{html}");
            assert_eq!(head(&html), head(&none), "{trust:?}");
        }
    }
}

#[test]
fn a_line_names_nobody() {
    for language in LANGUAGES {
        for (name, shell) in states() {
            let html = Run::speaking(shell, language).html();
            for block in blocks(&html) {
                let said = paragraphs(block).concat();
                assert!(
                    !said.contains("Ada") && !said.contains("<bdi"),
                    "{name}: {said}"
                );
            }
        }
    }
}

#[test]
fn a_line_is_a_quiet_block_of_the_width_of_the_design() {
    let sheet = sheet();
    let block = rule_body(&sheet, ".chat-device-block").expect("the rule");
    for set in ["background: var(--bg-hover)", "max-width: 600px"] {
        assert!(declarations(&block).iter().any(|one| one == set), "{set}");
    }
}

/// Seen in a window of 960 by 640 on `WebKitGTK`, in English and in Spanish.
#[test]
fn the_words_of_a_line_that_the_keyboard_went_to_come_clear_of_the_button_over_the_end() {
    let sheet = sheet();
    // The place of that button: its words stand above it with this margin.
    let button = rule_body(&sheet, ".way-back-button").expect("the rule");
    for set in ["bottom: 20px", "min-height: 40px"] {
        assert!(declarations(&button).iter().any(|one| one == set), "{set}");
    }
    for (selector, wanted) in [
        (
            ".chat-stream:has(.chat-device :focus-visible)",
            &["scroll-snap-type: y mandatory"][..],
        ),
        // For a moment only: the person scrolls freely after it.
        (
            ".chat-device:has(:focus-visible)",
            &[
                "scroll-margin-bottom: 66px",
                "animation: way-back-in-sight 0.4s",
            ],
        ),
    ] {
        let body = rule_body(&sheet, selector).unwrap_or_else(|| panic!("no rule of {selector}"));
        let set = declarations(&body);
        for wanted in wanted {
            assert!(set.iter().any(|one| one == wanted), "{selector}: {set:?}");
        }
    }
}

#[test]
fn a_chat_that_is_read_for_the_first_time_shows_no_line() {
    let opening = chatting(ada(Trust::NotVerified), Conversation::new(key(1)));
    assert!(!Run::at(opening).html().contains("chat-device"));
}

/// The shell in the window with the notices about the own devices.
struct InWindow {
    page: Page,
    chat: Rc<ChatDouble>,
    notices: Signal<FirstRun>,
}

impl InWindow {
    /// The shell at `start` under `notices`.
    fn over(start: Shell, notices: FirstRun) -> Self {
        let start = with_names(start);
        let chat = Rc::new(ChatDouble::new(held()));
        let model = Rc::new(Cell::new(None));
        let mut page = Page::open({
            let (chat, model) = (Rc::clone(&chat), Rc::clone(&model));
            move || {
                let port: Rc<dyn ChatBackend> = chat.clone();
                use_context_provider(|| ChatHandle(port));
                use_context_provider(OffsetHandle::utc);
                use_context_provider(|| NowHandle(now));
                use_context_provider(|| CopyKeys::Control);
                use_context_provider(|| StartLine::Program);
                let shell = use_signal(|| start.clone());
                let notices = use_signal(|| notices.clone());
                model.set(Some(notices));
                rsx! {
                    UnderNotices { model: notices,
                        ShellView { shell, tier: Some(Tier::SystemLogin) }
                    }
                }
            }
        });
        page.redraw();
        let notices = model.get().expect("the page was drawn");
        Self {
            page,
            chat,
            notices,
        }
    }

    /// The list of the changes of the own devices was read as `read`, and the
    /// window draws once.
    fn read(&mut self, read: OwnChanges) {
        let mut notices = self.notices;
        self.page.change(move || {
            let _ = notices
                .write()
                .apply(Event::Notices(NoticesEvent::Listed(read)));
        });
    }

    fn press(&mut self, control: NoticeControl) {
        assert!(self.page.submit(control.form(), &[]), "{control:?}");
    }

    fn is_ready(&self) -> bool {
        self.page.shows_id(device_line_form(Removed))
    }

    /// How many waits of the lines began.
    fn waits(&self) -> usize {
        let wait = ChatCall::Pause(SETTLED_AFTER);
        self.chat.calls().iter().filter(|one| **one == wait).count()
    }

    /// Runs what the last draw began, and gives how many waits began by now. No
    /// draw is asked for: a page that has to draw runs nothing before it.
    fn waits_begun(&mut self) -> usize {
        self.page.change(|| ());
        self.page.change(|| ());
        self.waits()
    }

    /// Checks that "Got it" has no form in the draw that `what` led to, and has
    /// one after the one more wait, where `before` had begun.
    #[track_caller]
    fn assert_waits_again(&mut self, before: usize, what: &str) {
        assert!(!self.is_ready(), "{what}: {}", self.page.html());
        assert_eq!(self.waits_begun(), before + 1, "{what}");
        assert!(!self.is_ready(), "{what}");
        self.chat.end_the_pause();
        self.page.redraw();
        assert!(self.is_ready(), "{what}: {}", self.page.html());
    }
}

/// The chat with one line that can be ended.
fn ready() -> Shell {
    rested(chat(vec![removed(1, 1)]))
}

#[test]
fn a_notice_of_the_own_devices_that_closes_gives_back_no_got_it_that_can_be_pressed() {
    for presses in [
        &[NoticeControl::Later][..],
        &[NoticeControl::NotMine, NoticeControl::LeaveGuide][..],
    ] {
        let mut window = InWindow::over(ready(), open_on(vec![own_added(1)]));
        for control in presses {
            assert!(window.page.shows_id(NOTICES_ROOT));
            assert!(!window.is_ready(), "{control:?}");
            assert_eq!(window.waits(), 0, "no wait runs behind a notice");
            window.press(*control);
        }
        assert!(!window.page.shows_id(NOTICES_ROOT));
        window.assert_waits_again(0, &format!("{presses:?}"));
    }
}

#[test]
fn a_bar_of_the_window_that_comes_changes_or_goes_begins_the_wait_again() {
    let unread = || OwnChanges {
        changes: Err(NotRead),
        ..in_account(Vec::new())
    };
    let mut window = InWindow::over(ready(), open_with(in_account(Vec::new())));
    assert!(window.is_ready());
    for (what, read) in [
        ("a bar comes", in_account(vec![own_added(1)])),
        ("its number", in_account(vec![own_added(1), own_added(2)])),
        ("the bar goes", in_account(Vec::new())),
        ("the list cannot be read", unread()),
        ("the list can be read", in_account(Vec::new())),
    ] {
        let before = window.waits();
        window.read(read.clone());
        window.assert_waits_again(before, what);
        // The control: the same again begins no wait.
        window.read(read);
        assert!(window.is_ready(), "{what}");
        assert_eq!(window.waits_begun(), before + 1, "{what}");
    }
}
