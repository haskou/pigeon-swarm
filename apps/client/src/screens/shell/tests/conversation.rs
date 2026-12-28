// SPDX-License-Identifier: AGPL-3.0-only
//! A conversation in a page: what each state and gate draws, what each
//! control does, what the composer hands the port and what it never does,
//! and the planted payloads of every slot a conversation adds.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use pigeon_platform::utc_offset::{LocalOffset, UtcOffset};

use super::dialogs::after;
use super::variants::{DELIVERY_STATES, ENDED_REASONS, HISTORY_FAULTS, SEND_FAULTS, TRUSTS};
use super::{Run, changed, open_with, said_clock, said_day, say, sheet};
use crate::components::icon::IconName;
use crate::model::shell::strings::chat as chat_strings;
use crate::model::shell::strings::trust as trust_strings;
use crate::model::shell::{
    Check, Composer, ComposerPhase, Conversation, Excess, LeftUnsent, Link, LocalLine, Main, Mark,
    MessageKey, Number, Outcome, Pending, PortAnswer, SendTicket, Shell, ShellEffect, ShellEvent,
    TextOf, UserEvent,
};
use crate::port::chat::{
    AddedBy, ContactLine, ContactName, Delivery, Direction, HasWritten, HistoryFault, HistorySlice,
    Line, LinkState, MAX_MESSAGE_BYTES, MessageText, Rest, SendFault, SendOutcome, StartFault,
    StoreFault, Trust,
};
use crate::port::devices::DeviceState;
use crate::port::doubles::chat::{
    ChatCall, at, by_username, contact, device, key, known_as, line, me, number, own_devices,
    own_line, row, sent_at, slice, told,
};
use crate::port::first_run::Tier;
use crate::screens::shell::FixedOffset;
use crate::screens::shell::conversation::{offset_after, shown_of};
use crate::screens::shell::handlers::{FieldForm, ShellControl, retry_form, retry_pending_form};
use crate::test_probes::{
    DIRECTION_CONTROLS, OTHER_LIVE_PARTS, assert_name_shows_text, assert_only_user_colours,
    assert_slot_shows_text, assert_takes_nothing_from_outside, classes_of, escaped, has_rule_for,
    marked_parts, rule_body,
};
use crate::text::Language;
use crate::text::cut::LINES_PER_PIECE;
use crate::text::shell::chat;

/// 12 November 2026, 09:05 UTC, in milliseconds.
const NOV_12_0905: u64 = 1_794_474_300_000;
/// The next day, 18:30 UTC.
const NOV_13_1830: u64 = NOV_12_0905 + 86_400_000 + 9 * 3_600_000 + 25 * 60_000;

/// A zone `hours` east of UTC.
fn zone(hours: i32) -> UtcOffset {
    UtcOffset::from_seconds(hours * 3_600).expect("a zone within 18 hours")
}

/// The local time is the stored one.
fn utc() -> FixedOffset {
    FixedOffset(UtcOffset::UTC)
}

/// A zone that moves its clock one hour forward at `change_ms`: daylight
/// saving, as the platform source answers it per instant.
struct SpringForward {
    /// The instant of the change, in milliseconds since 1970 UTC.
    change_ms: u64,
}

impl LocalOffset for SpringForward {
    fn offset_at(&self, instant: SystemTime) -> UtcOffset {
        let change = SystemTime::UNIX_EPOCH + Duration::from_millis(self.change_ms);
        zone(if instant < change { 1 } else { 2 })
    }
}

/// "Ada" with `trust`.
pub(super) fn ada(trust: Trust) -> ContactLine {
    ContactLine {
        trust,
        ..contact(1, "Ada")
    }
}

/// The conversation with key 1, its newest page read, holding `lines`.
pub(super) fn read(lines: Vec<Line>) -> Conversation {
    read_page(slice(lines))
}

/// The conversation with key 1 after `page`, its newest one, came.
pub(super) fn read_page(page: HistorySlice) -> Conversation {
    let mut shell = chatting(ada(Trust::NotVerified), Conversation::new(key(1)));
    let page = shell.page_answer(None, Ok(page));
    let outcome = shell.apply(page);
    if let Outcome::Moved(ShellEffect::ReadDelivery { with, .. }) = outcome {
        let rows = Vec::new();
        shell.apply(ShellEvent::Port(PortAnswer::DeliveryRead { with, rows }));
    }
    shell.chat().expect("the chat is open").clone()
}

/// The chat with Ada after a read of its newest page that failed with `fault`.
pub(super) fn faulty(fault: HistoryFault) -> Shell {
    let mut shell = chatting(ada(Trust::NotVerified), read(Vec::new()));
    let failed = shell.page_answer(None, Err(fault));
    shell.apply(failed);
    shell
}

/// The conversation with key 1 after a send that went ahead to keys that changed.
/// It holds no message.
fn warned() -> Conversation {
    let (to, ticket) = (key(1), SendTicket::new(0));
    let mut shell = chatting(ada(Trust::NotVerified), read(Vec::new()));
    let outcome = SendOutcome {
        warned: true,
        slice: slice(Vec::new()),
        ..sent_at(0, "Hi Ada")
    };
    let text = MessageText::new("Hi Ada".to_owned());
    for event in [
        ShellEvent::User(UserEvent::SendSubmitted { to, text }),
        ShellEvent::Port(PortAnswer::TextStored {
            to,
            ticket,
            answer: Ok(row(0)),
        }),
        ShellEvent::Port(PortAnswer::Sent {
            to,
            ticket,
            answer: Ok(outcome),
        }),
    ] {
        let taken = shell.apply(event);
        assert!(matches!(taken, Outcome::Moved(_)), "{taken:?}");
    }
    // The page that follows the send does not bring the message, so the chat
    // still holds none and has its first lines.
    let page = shell.page_answer(None, Ok(slice(Vec::new())));
    shell.apply(page);
    shell.chat().expect("the chat is open").clone()
}

/// The account of "Sam Rivera" with `row`, in the conversation `chat`.
pub(super) fn chatting(row: ContactLine, chat: Conversation) -> Shell {
    changed(open_with(me("Sam Rivera", "sam"), vec![row], 0), |shell| {
        *shell.main_mut() = Main::Conversation(chat);
    })
}

/// One message of each side.
fn talk() -> Vec<Line> {
    vec![
        line(0, Direction::Received, "Hi Sam", NOV_12_0905),
        line(1, Direction::Sent, "Hi Ada", NOV_13_1830),
    ]
}

/// A conversation with "Ada" with one message of each side.
pub(super) fn talking() -> Shell {
    chatting(ada(Trust::NotVerified), read(talk()))
}

/// The conversation with "Ada", who is `row`, with one own message for each of
/// `states`, oldest first: "first", "second" and so on.
pub(super) fn own_messages(row: ContactLine, states: &[Delivery]) -> Shell {
    let lines =
        (0..)
            .zip(["first", "second", "third"])
            .zip(states)
            .map(|((place, text), state)| Line {
                time_ms: NOV_12_0905,
                ..own_line(place, text, told(1, *state))
            });
    chatting(row, read(lines.collect()))
}

/// Three own messages: one waits, one was not delivered, one was sent.
pub(super) fn three_sends() -> Shell {
    own_messages(
        ada(Trust::NotVerified),
        &[Delivery::Waiting, Delivery::NotDelivered, Delivery::Sent],
    )
}

/// `shell` with the composer of Ada at `phase`.
pub(super) fn composing(mut shell: Shell, phase: ComposerPhase) -> Shell {
    shell.composers.insert(
        key(1),
        Composer {
            phase,
            ..Composer::new()
        },
    );
    shell
}

/// A pending own message of `text`, ticket `number`, whose send runs, or
/// was refused for `failed`.
fn pending_row(number: u64, text: &str, failed: Option<SendFault>) -> Pending {
    Pending {
        ticket: SendTicket::new(number),
        of: TextOf::Unsent(row(700)),
        text: MessageText::new(text.to_owned()),
        after: None,
        known: true,
        failed,
        doubt: false,
    }
}

/// `shell` with a pending own message of `text` to Ada, ticket `number`,
/// whose send runs, or was refused for `failed`.
pub(super) fn pending(
    mut shell: Shell,
    number: u64,
    text: &str,
    failed: Option<SendFault>,
) -> Shell {
    // Sent after every message the open chat shows.
    let after = shell
        .chat()
        .and_then(|chat| Some(shell.drawn(chat).last()?.line.at));
    shell.pending.entry(key(1)).or_default().push(Pending {
        after,
        ..pending_row(number, text, failed)
    });
    shell
}

/// `shell` with `lines` kept as the messages of Ada this device could not
/// store.
fn with_local(mut shell: Shell, lines: Vec<LocalLine>) -> Shell {
    shell.local.insert(key(1), lines);
    shell
}

/// Sends `text` through the composer form.
fn type_and_send(run: &mut Run, text: &str) -> bool {
    let form = FieldForm::Message(key(1));
    run.page.submit(form.form(), &[(form.field(), text)])
}

/// The states that differ by one variant of a fault, a reason or a verdict.
fn states_of_every_variant() -> Vec<(String, Shell)> {
    let mut states = Vec::new();
    for &fault in HISTORY_FAULTS {
        states.push((format!("{fault:?}"), faulty(fault)));
    }
    for &fault in SEND_FAULTS {
        states.push((
            format!("refused {fault:?}"),
            composing(
                talking(),
                ComposerPhase::NotStored(StoreFault::Refused(fault)),
            ),
        ));
        states.push((
            format!("not sent {fault:?}"),
            pending(talking(), 0, "fourth", Some(fault)),
        ));
    }
    for &why in ENDED_REASONS {
        states.push((
            format!("unconfirmed {why:?}"),
            own_messages(ada(Trust::NotVerified), &[Delivery::Unconfirmed(Some(why))]),
        ));
    }
    for &state in DELIVERY_STATES {
        // Alone, and as an old message over a sent one.
        states.push((
            format!("{state:?}"),
            own_messages(ada(Trust::NotVerified), &[state, Delivery::Sent]),
        ));
        states.push((
            format!("newest {state:?}"),
            own_messages(ada(Trust::NotVerified), &[state]),
        ));
    }
    for &trust in TRUSTS {
        states.push((format!("{trust:?}"), chatting(ada(trust), read(Vec::new()))));
    }
    states.extend(super::unsent::states());
    states
}

/// The conversation of [`talking`] opened and read, on an account whose devices
/// are in `states`, this one first.
fn on_devices(states: &[DeviceState]) -> Shell {
    let rows = (1..)
        .zip(states)
        .map(|(digit, state)| device(digit, *state, digit == 1))
        .collect();
    let mut shell = chatting(ada(Trust::NotVerified), Conversation::new(key(1)));
    let page = shell.page_answer(None, Ok(slice(talk())));
    let Outcome::Moved(ShellEffect::LoadDevices { op }) = shell.apply(page) else {
        panic!("the devices are not read");
    };
    let loaded = PortAnswer::DevicesLoaded {
        op,
        answer: Ok(own_devices(rows)),
    };
    assert_eq!(
        shell.apply(ShellEvent::Port(loaded)),
        Outcome::Moved(ShellEffect::None)
    );
    shell
}

/// A conversation with one received message of three pieces, after `presses` on
/// "Show more of it".
fn long_message(presses: usize) -> Shell {
    let text = "a line\n".repeat(3 * LINES_PER_PIECE - 1);
    let mut shell = chatting(
        ada(Trust::NotVerified),
        read(vec![line(0, Direction::Received, &text, NOV_12_0905)]),
    );
    for _ in 0..presses {
        let press = UserEvent::MorePressed(MessageKey::Stored(row(0)));
        assert_eq!(
            shell.apply(ShellEvent::User(press)),
            Outcome::Moved(ShellEffect::None)
        );
    }
    shell
}

/// Every state of a conversation, by name.
pub(super) fn every_state() -> Vec<(String, Shell)> {
    parts().into_iter().flatten().collect()
}

/// The states of [`every_state`] in parts of about the same number of controls:
/// a test that draws a page for each control takes one part, so that its parts
/// run side by side. The first part is the chats.
fn parts() -> [Vec<(String, Shell)>; 7] {
    let mut chats = chat_states();
    chats.extend(states_of_every_variant());
    chats.extend(super::news::states());
    chats.extend(super::contact_devices::states());
    let [privacy, nodes, account, password, profile, username] = super::history::parts();
    [chats, privacy, nodes, account, password, profile, username]
}

/// The states of a chat, by name, without the ones that differ by one variant.
fn chat_states() -> Vec<(String, Shell)> {
    let mut states = vec![
        (
            "loading".to_owned(),
            chatting(ada(Trust::NotVerified), Conversation::new(key(1))),
        ),
        (
            "empty".to_owned(),
            chatting(ada(Trust::NotVerified), read(Vec::new())),
        ),
        ("talking".to_owned(), talking()),
        ("a long message".to_owned(), long_message(0)),
        ("a long message, more of it".to_owned(), long_message(1)),
        ("a long message, all of it".to_owned(), long_message(2)),
        ("three sends".to_owned(), three_sends()),
        (
            "talking, with another device".to_owned(),
            on_devices(&[DeviceState::Active, DeviceState::Active]),
        ),
        (
            "sending".to_owned(),
            pending(three_sends(), 0, "fourth", None),
        ),
        (
            "not sent".to_owned(),
            pending(
                pending(three_sends(), 0, "fourth", Some(SendFault::Unreachable)),
                1,
                "fifth",
                None,
            ),
        ),
        (
            "paused".to_owned(),
            chatting(ada(Trust::KeysChangedVerified), read(Vec::new())),
        ),
        (
            "held only".to_owned(),
            chatting(by_username(1, "Ada"), read(Vec::new())),
        ),
        (
            "keys changed, not verified".to_owned(),
            chatting(ada(Trust::KeysChangedNotVerified), read(Vec::new())),
        ),
        (
            "verified".to_owned(),
            chatting(ada(Trust::Verified), read(Vec::new())),
        ),
    ];
    let older = chatting(
        ada(Trust::NotVerified),
        read(vec![line(5, Direction::Received, "late", NOV_12_0905)]),
    );
    states.push(("older".to_owned(), older.clone()));
    states.push((
        "loading older".to_owned(),
        after(older, UserEvent::OlderPressed),
    ));
    let local = vec![
        LocalLine {
            number: 0,
            text: MessageText::new("kept here".to_owned()),
        },
        LocalLine {
            number: 1,
            text: MessageText::new("and here".to_owned()),
        },
    ];
    states.push((
        "not saved".to_owned(),
        with_local(chatting(ada(Trust::NotVerified), read(Vec::new())), local),
    ));
    states.push((
        "warned".to_owned(),
        chatting(ada(Trust::NotVerified), warned()),
    ));
    states
}

#[test]
fn chat_details_opens_the_details_of_the_contact_and_reads_only_its_profile() {
    let mut run = Run::at(talking());
    assert!(run.press(ShellControl::ChatDetails));
    assert_eq!(
        *run.model().main(),
        Main::Contact(crate::model::shell::Details {
            profile: crate::model::shell::ContactProfile::None,
            ..crate::model::shell::Details::of(key(1))
        })
    );
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::ContactProfile(key(1))]
    );
    assert!(
        run.html()
            .contains("<h2 class=\"details-name\"><bdi>Ada</bdi></h2>"),
        "{}",
        run.html()
    );
}

#[test]
fn the_head_shows_the_chip_of_the_trust_that_the_library_stores() {
    let html = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new()))).html();
    assert!(html.contains("</svg>Not verified</span>"), "{html}");
    let html = Run::at(chatting(ada(Trust::Verified), read(Vec::new()))).html();
    assert!(
        html.contains("<span class=\"chip ok\">Verified</span>"),
        "{html}"
    );
    for keys in [Trust::KeysChangedVerified, Trust::KeysChangedNotVerified] {
        let html = Run::at(chatting(ada(keys), read(Vec::new()))).html();
        // A warn chip carries the alert icon of the design.
        let alert = format!(
            "<path d=\"{}\"></path></svg>Keys changed</span>",
            IconName::Alert.path()
        );
        assert!(html.contains("<span class=\"chip warn\"><svg"), "{html}");
        assert!(html.contains(&alert), "{html}");
    }
}

#[test]
fn an_empty_conversation_says_who_can_read_it() {
    let html = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new()))).html();
    assert!(
        html.contains(
            "Only you and whoever holds this account can read the messages of this chat. \
             Only the safety number proves who that is."
        ),
        "{html}"
    );
    let loading = Run::at(chatting(ada(Trust::NotVerified), Conversation::new(key(1)))).html();
    assert!(!loading.contains(&say(chat::PRIVATE)), "{loading}");
}

#[test]
fn messages_show_oldest_first_with_the_day_the_writer_and_the_clock() {
    let html = Run::at(talking()).html();
    let first_day = html
        .find(&said_day(NOV_12_0905, UtcOffset::UTC))
        .expect("the first day");
    let first = html.find("Hi Sam").expect("the first message");
    let second_day = html
        .find(&said_day(NOV_13_1830, UtcOffset::UTC))
        .expect("the second day");
    let second = html.find("Hi Ada").expect("the second message");
    assert!(
        first_day < first && first < second_day && second_day < second,
        "{html}"
    );
    assert_eq!(
        said_day(NOV_12_0905, UtcOffset::UTC),
        "Thursday, 12 November 2026"
    );
    assert!(
        html.contains(&said_clock(NOV_12_0905, UtcOffset::UTC)),
        "{html}"
    );
    assert!(html.contains(">09:05<"), "{html}");
    assert!(html.contains(">18:30<"), "{html}");
    assert!(!html.contains("UTC"), "{html}");
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    assert!(html.contains("class=\"message own\""), "{html}");
    assert!(html.contains("<p dir=\"auto\">Hi Sam</p>"), "{html}");
}

#[test]
fn each_name_over_a_message_and_each_avatar_take_the_colour_of_the_account() {
    // From usercolor.py: Ada (key 1) fills #2c5389 and is named in #b5d3fe;
    // the own account (key 0xEE) fills #6e3d70 and is named in #edbfed.
    let html = Run::at(talking()).html();
    assert!(
        html.contains(
            "<span class=\"message-name\" style=\"color:#b5d3fe;\"><bdi>Ada</bdi></span>"
        ),
        "{html}"
    );
    assert!(
        html.contains(
            "<span class=\"message-name\" style=\"color:#edbfed;\"><bdi>Sam Rivera</bdi></span>"
        ),
        "{html}"
    );
    // Ada: the side row, the head and her message; the own account: the
    // user bar and the own message.
    assert_eq!(
        html.matches("style=\"background-color:#2c5389;\">A</span>")
            .count(),
        3,
        "{html}"
    );
    assert_eq!(
        html.matches("style=\"background-color:#6e3d70;\">S</span>")
            .count(),
        2,
        "{html}"
    );
    // The name in the head keeps the colour of the style sheet, as drawn.
    assert!(
        html.contains("<h2 id=\"chat-name\" class=\"chat-name\"><bdi>Ada</bdi></h2>"),
        "{html}"
    );
}

#[test]
fn an_own_message_before_the_own_account_is_known_keeps_the_colours_of_the_style_sheet() {
    let html = Run::at(changed(talking(), |shell| shell.me = None)).html();
    assert!(
        html.contains("<span class=\"message-name\"><bdi>You</bdi></span>"),
        "{html}"
    );
    assert!(
        html.contains("<span class=\"avatar avatar-40\" aria-hidden=\"true\">Y</span>"),
        "{html}"
    );
    // Ada keeps her colour.
    assert!(
        html.contains(
            "<span class=\"message-name\" style=\"color:#b5d3fe;\"><bdi>Ada</bdi></span>"
        ),
        "{html}"
    );
}

#[test]
fn show_older_messages_reads_the_page_before_the_oldest_message_read() {
    let shell = chatting(
        ada(Trust::NotVerified),
        read(vec![line(5, Direction::Received, "late", NOV_12_0905)]),
    );
    let mut run = Run::at(shell);
    assert!(
        run.html().contains(&say(chat::SHOW_OLDER)),
        "{}",
        run.html()
    );
    assert!(run.press(ShellControl::Older));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::Page(key(1), Some(at(5)))]
    );
    let html = Run::at(talking()).html();
    assert!(
        !html.contains(&say(chat::SHOW_OLDER)),
        "the start of the history: {html}"
    );
    let late = read(vec![line(5, Direction::Received, "late", NOV_12_0905)]);
    let busy = after(
        chatting(ada(Trust::NotVerified), late),
        UserEvent::OlderPressed,
    );
    let html = Run::at(busy).html();
    assert!(html.contains(&say(chat::LOADING_OLDER)), "{html}");
    assert!(!html.contains(&say(chat::SHOW_OLDER)), "{html}");
}

#[test]
fn a_message_that_was_not_sent_and_one_in_doubt_stand_apart_in_the_chat() {
    let states = [Delivery::NotDelivered, Delivery::Unconfirmed(None)];
    for (language, not_sent, in_doubt) in [
        (
            Language::ENGLISH,
            "This message couldn’t be sent.",
            "No confirmation so far. This person may have it.",
        ),
        (
            Language::SPANISH,
            "No se pudo enviar este mensaje.",
            "Sin confirmación por ahora. Puede que esta persona lo tenga.",
        ),
    ] {
        let shell = own_messages(ada(Trust::NotVerified), &states);
        let html = Run::speaking(shell, language).html();
        let places = ["first", not_sent, "second", in_doubt].map(|part| html.find(part));
        assert!(places.iter().all(Option::is_some), "{places:?}: {html}");
        assert!(places.is_sorted(), "{places:?}: {html}");
        for line in [not_sent, in_doubt] {
            assert_eq!(html.matches(line).count(), 1, "{line}: {html}");
        }
    }
}

#[test]
fn the_delivery_line_shows_waiting_not_delivered_and_sent_with_no_label() {
    let run = Run::at(three_sends());
    let html = run.html();
    assert!(html.contains(&say(chat::WAITING)), "{html}");
    let failed = "This message couldn’t be sent.";
    assert!(run.page.shows_id(&retry_form(at(1))), "{html}");
    assert!(!run.page.shows_id(&retry_form(at(0))), "{html}");
    assert!(html.contains(">Sent<"), "{html}");
    // No label stands for what the app does not show yet.
    assert_eq!(marked_parts(&html), marked_parts(&empty_chat()));
    assert!(!html.contains("Delivered"), "{html}");
    let order = [
        "first",
        &say(chat::WAITING),
        "second",
        failed,
        "third",
        ">Sent<",
    ];
    let places: Vec<usize> = order
        .iter()
        .map(|part| html.find(part).expect(part))
        .collect();
    assert!(places.windows(2).all(|pair| pair[0] < pair[1]), "{html}");
}

/// The page of the chat with "Ada" with no message.
fn empty_chat() -> String {
    Run::at(own_messages(ada(Trust::NotVerified), &[])).html()
}

/// What a message that waits says, and one that waits for some devices: while
/// the app sends it again by itself, and while it does not.
const WAITING: [(Language, [&str; 2], [&str; 2]); 2] = [
    (
        Language::ENGLISH,
        [
            "Waiting to send. Pigeon Swarm keeps trying for some days while it is open and unlocked.",
            "The app keeps trying for some days while it is open and unlocked.",
        ],
        [">Waiting to send<", ">Not sent everywhere<"],
    ),
    (
        Language::SPANISH,
        [
            "Esperando para enviar. Pigeon Swarm sigue intentándolo durante unos días mientras está abierto y desbloqueado.",
            "La aplicación sigue intentándolo durante unos días mientras está abierta y desbloqueada.",
        ],
        [">Esperando para enviar<", ">No enviado a todos los sitios<"],
    ),
];

#[test]
fn a_waiting_message_says_that_the_app_keeps_trying_only_while_it_does() {
    let states = [Delivery::Waiting, Delivery::Partly(Rest::Waiting)];
    let with = |trust, link| changed(own_messages(ada(trust), &states), |shell| shell.link = link);
    let open = Link::Open(LinkState::Connected);
    let tried = [
        with(Trust::NotVerified, open),
        with(Trust::Verified, open),
        with(Trust::KeysChangedNotVerified, open),
        with(Trust::NotVerified, Link::Open(LinkState::Unreachable)),
        // The account is opened by itself once its node is back.
        with(
            Trust::NotVerified,
            Link::OpenFailed(StartFault::Unreachable),
        ),
    ];
    let not_tried = [
        // Sending to the contact is paused.
        with(Trust::KeysChangedVerified, open),
        // The session has no open inbox, and only a press opens it.
        with(Trust::NotVerified, Link::OpenFailed(StartFault::Refused)),
        // The ticks are over.
        with(Trust::NotVerified, Link::Open(LinkState::DeviceRemoved)),
        with(Trust::NotVerified, Link::Open(LinkState::Closed)),
    ];
    for (language, long, short) in WAITING {
        for (shells, said, never) in [
            (tried.as_slice(), long, short),
            (not_tried.as_slice(), short, long),
        ] {
            for shell in shells {
                let html = drawn_in(shell.clone(), language);
                for words in said {
                    assert!(html.contains(words), "{words}: {html}");
                }
                for words in never {
                    assert!(!html.contains(words), "{words}: {html}");
                }
                // It waits: there is nothing to press.
                assert!(!html.contains(&retry_form(at(0))), "{html}");
            }
        }
    }
}

#[test]
fn a_message_nothing_is_known_of_says_so_and_is_not_marked_as_sent() {
    let unknown = own_messages(ada(Trust::NotVerified), &[Delivery::NotKnown]);
    let html = Run::at(unknown).html();
    assert!(html.contains(&say(chat::NOT_KNOWN)), "{html}");
    assert!(!html.contains(">Sent<"), "{html}");
    assert_eq!(marked_parts(&html), marked_parts(&empty_chat()));
}

#[test]
fn the_old_messages_nothing_is_known_of_have_one_line_after_the_last() {
    let old = [Delivery::NotKnown, Delivery::NotKnown, Delivery::Sent];
    let html = Run::at(own_messages(ada(Trust::NotVerified), &old)).html();
    let above = say(chat::NOT_KNOWN_ABOVE);
    assert_eq!(html.matches(&above).count(), 1, "{html}");
    assert!(!html.contains(&say(chat::NOT_KNOWN)), "{html}");
    let places: Vec<usize> = ["first", "second", &above, "third"]
        .iter()
        .map(|part| html.find(part).expect(part))
        .collect();
    assert!(places.windows(2).all(|pair| pair[0] < pair[1]), "{html}");
}

#[test]
fn a_message_partly_lost_warns_and_offers_no_button() {
    let lost = Delivery::Partly(Rest::Lost);
    let run = Run::at(own_messages(ada(Trust::NotVerified), &[lost]));
    let html = run.html();
    let more = chat_strings::delivery_words(lost, true, false)
        .more
        .expect("a warning");
    assert!(html.contains(&escaped(&say(more))), "{html}");
    assert!(html.contains("class=\"delivery warn\""), "{html}");
    assert!(rule(".delivery.warn").contains("var(--orange)"));
    assert!(!run.page.shows_id(&retry_form(at(0))), "{html}");
    // The warning stays while sending is paused: this device may send later.
    let paused = Run::at(own_messages(ada(Trust::KeysChangedVerified), &[lost])).html();
    assert!(paused.contains(&escaped(&say(more))), "{paused}");
    // The control: a message no device is known to have offers it.
    let none = Delivery::NotDelivered;
    let run = Run::at(own_messages(ada(Trust::NotVerified), &[none]));
    assert!(run.page.shows_id(&retry_form(at(0))), "{}", run.html());
}

#[test]
fn try_again_sends_the_text_of_that_message_again() {
    let mut run = Run::at(three_sends());
    run.chat
        .rewrite(|script| script.send = Ok(sent_at(3, "second")));
    assert!(run.page.submit(&retry_form(at(1)), &[]));
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::SendAgain(key(1), MessageText::new("second".to_owned())),
            ChatCall::Chats(None, 0)
        ]
    );
}

#[test]
fn try_again_is_not_offered_under_a_message_whose_retry_is_pending() {
    let mut shell = pending(three_sends(), 0, "second", None);
    for sent_again in shell.pending.values_mut().flatten() {
        sent_again.of = TextOf::Message(row(1));
    }
    let run = Run::at(shell);
    let html = run.html();
    // The message stays, with its state, over its pending copy.
    assert_eq!(html.matches("second").count(), 2, "{html}");
    assert!(!run.page.shows_id(&retry_form(at(1))), "{html}");
}

#[test]
fn try_again_is_offered_while_a_send_runs_and_not_when_sending_is_shut() {
    let run = Run::at(pending(three_sends(), 0, "fourth", None));
    assert!(run.page.shows_id(&retry_form(at(1))), "{}", run.html());
    let mut paused = pending(three_sends(), 0, "fourth", Some(SendFault::NotSent));
    paused.contacts.rows = vec![ada(Trust::KeysChangedVerified)];
    let run = Run::at(paused);
    assert!(!run.page.shows_id(&retry_form(at(1))), "{}", run.html());
    assert!(
        !run.page.shows_id(&retry_pending_form(SendTicket::new(0))),
        "{}",
        run.html()
    );
}

#[test]
fn the_composer_hands_the_typed_text_to_the_port_and_takes_the_next() {
    let mut run = Run::at(talking());
    let html = run.html();
    assert!(html.contains("placeholder=\"Write a message\""), "{html}");
    assert!(html.contains("autocomplete=\"off\""), "{html}");
    assert!(type_and_send(&mut run, "hola"));
    assert_eq!(
        run.chat.calls(),
        [
            ChatCall::NextEvent,
            ChatCall::Send(key(1), MessageText::new("hola".to_owned()), None),
            ChatCall::Chats(None, 0)
        ]
    );
    let composer = run.model().composer(key(1));
    assert_eq!(composer.phase, ComposerPhase::Ready);
    // A new, empty form: no form is ever drawn with a text in it.
    assert_eq!(composer.form, 1);
    assert!(!run.html().contains("initial_value"), "{}", run.html());
}

#[test]
fn an_own_message_shows_at_once_as_sending_last_and_leaves_send_on() {
    let html = Run::at(pending(talking(), 0, "en camino", None)).html();
    assert!(
        !tag_with_class(&html, "send-button").contains("disabled"),
        "{html}"
    );
    let sending = html
        .find(&say(chat::SENDING))
        .unwrap_or_else(|| panic!("{html}"));
    let text = html.find("en camino").unwrap_or_else(|| panic!("{html}"));
    // After every stored message, and not marked as not saved.
    assert!(
        html.rfind("Hi Ada").is_some_and(|stored| stored < text),
        "{html}"
    );
    assert!(text < sending, "{html}");
    assert!(!html.contains(&say(chat::NOT_SAVED)), "{html}");
}

#[test]
fn a_refused_send_says_why_on_its_row_keeps_its_text_and_offers_try_again() {
    let mut run = Run::at(talking());
    run.chat
        .rewrite(|script| script.send = Err(SendFault::Unreachable));
    assert!(type_and_send(&mut run, "hola"));
    let html = run.html();
    assert!(
        html.contains("A node that this message needs cannot be reached. Try again."),
        "{html}"
    );
    assert!(html.contains("hola"), "{html}");
    // The new form is empty: the text waits on its row, not in the field.
    assert!(!html.contains("initial_value"), "{html}");
    assert_eq!(html.matches("hola").count(), 1, "{html}");
    let retry = retry_pending_form(SendTicket::new(0));
    assert!(run.page.shows_id(&retry), "{html}");
    run.chat
        .rewrite(|script| script.send = Ok(sent_at(2, "hola")));
    assert!(run.page.submit(&retry, &[]));
    assert!(
        run.chat.calls().ends_with(&[
            ChatCall::SendUnsent(key(1), row(0)),
            ChatCall::Chats(None, 0)
        ]),
        "{:?}",
        run.chat.calls()
    );
}

#[test]
fn an_empty_or_too_long_message_asks_the_port_for_nothing() {
    let mut run = Run::at(talking());
    assert!(type_and_send(&mut run, "   "));
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent]);
    let long = "é".repeat(MAX_MESSAGE_BYTES / 2 + 1);
    assert!(long.chars().count() < MAX_MESSAGE_BYTES);
    assert!(type_and_send(&mut run, &long));
    assert_eq!(run.chat.calls(), [ChatCall::NextEvent]);
    assert!(
        run.html().contains("This message is too long."),
        "{}",
        run.html()
    );
}

#[test]
fn a_message_that_is_too_long_says_how_many_characters_do_not_fit() {
    let over = |count| {
        let excess = Excess::of(&MessageText::new("a".repeat(MAX_MESSAGE_BYTES + count)));
        let phase = ComposerPhase::TooLong(excess.expect("too long"));
        composing(talking(), phase)
    };
    for (language, count, title, said) in [
        (
            Language::ENGLISH,
            1,
            "This message is too long.",
            "The last character does not fit. Shorten the message, then send.",
        ),
        (
            Language::ENGLISH,
            37,
            "This message is too long.",
            "The last 37 characters do not fit. Shorten the message, then send.",
        ),
        (
            Language::SPANISH,
            1,
            "Este mensaje es demasiado largo.",
            "El último carácter no cabe. Acorta el mensaje y envíalo.",
        ),
        (
            Language::SPANISH,
            37,
            "Este mensaje es demasiado largo.",
            "Los últimos 37 caracteres no caben. Acorta el mensaje y envíalo.",
        ),
    ] {
        let html = drawn_in(over(count), language);
        assert!(html.contains(title), "{html}");
        assert!(html.contains(said), "{said}: {html}");
    }
    // The control: a refusal of the account library has no number, and its words.
    let refused = StoreFault::Refused(SendFault::TooLong);
    let html = Run::at(composing(talking(), ComposerPhase::NotStored(refused))).html();
    assert!(html.contains("Shorten it, then send."), "{html}");
}

#[test]
fn a_paused_conversation_shows_the_hold_bar_and_no_composer() {
    let mut shell = three_sends();
    shell.contacts.rows = vec![ada(Trust::KeysChangedVerified)];
    let mut run = Run::at(shell);
    let html = run.html();
    let notice = trust_strings::keys_changed(Trust::KeysChangedVerified).expect("a notice");
    assert!(html.contains(&escaped(&say(notice.title))), "{html}");
    assert!(html.contains(&say(chat::COMPARE_NUMBER)), "{html}");
    assert!(
        !run.page.shows_id(FieldForm::Message(key(1)).form()),
        "{html}"
    );
    assert!(!html.contains("<input"), "{html}");
    assert!(run.press(ShellControl::Compare));
    let Main::Contact(details) = run.model().main().clone() else {
        panic!("the details: {:?}", run.model().main());
    };
    assert_eq!(details.account, key(1));
    assert_eq!(details.check, Check::Typing);
    assert_eq!(details.number, Number::Shown(number()));
    assert_eq!(
        run.chat.calls(),
        [ChatCall::NextEvent, ChatCall::SafetyNumber(key(1))]
    );
}

#[test]
fn a_contact_held_by_username_has_the_composer_and_the_note_of_the_request() {
    let run = Run::at(chatting(by_username(1, "Ada"), read(Vec::new())));
    let html = run.html();
    assert!(
        run.page.shows_id(FieldForm::Message(key(1)).form()),
        "{html}"
    );
    assert!(html.contains("placeholder=\"Write a message\""), "{html}");
    assert!(
        !html.contains(&say(chat::COMPOSER_OFF)),
        "the composer is the open one: {html}"
    );
    assert!(html.contains(NO_MESSAGE_YET), "{html}");
    assert!(
        html.contains(
            "Until this person accepts you, your messages arrive as a request, which can be accepted or ignored. You are not told if it is ignored."
        ),
        "{html}"
    );
    assert!(html.contains("class=\"note info\""), "{html}");
    // The note stands above the composer.
    let note = html.find(NO_MESSAGE_YET).expect("the note");
    let composer = html.find("class=\"composer\"").expect("the composer");
    assert!(note < composer, "{html}");
}

/// The title of the note over the composer while no message of the contact is on
/// this device.
const NO_MESSAGE_YET: &str = "No message from this person on this device yet";

#[test]
fn the_note_and_the_first_line_show_for_none_stored_only() {
    for added_by in [
        AddedBy::Card,
        AddedBy::Username,
        AddedBy::Request,
        AddedBy::NotKnown,
    ] {
        for (has_written, claims) in [
            (HasWritten::Yes, false),
            (HasWritten::NoneStored, true),
            (HasWritten::NotKnown, false),
        ] {
            let row = known_as(1, "Ada", added_by, has_written);
            let html = Run::at(chatting(row, read(Vec::new()))).html();
            let of = format!("{added_by:?} {has_written:?}");
            assert_eq!(html.contains(NO_MESSAGE_YET), claims, "{of}: {html}");
            assert_eq!(html.contains("intro-empty"), claims, "{of}: {html}");
        }
    }
}

#[test]
fn an_unknown_origin_makes_no_claim() {
    let first_line = |added_by| {
        let row = known_as(1, "Ada", added_by, HasWritten::NotKnown);
        let html = Run::at(chatting(row, read(Vec::new()))).html();
        assert!(html.contains("class=\"intro-name\""), "{html}");
        let says = html.contains(&say(chat::PRIVATE));
        assert_eq!(says, html.contains("intro-private"));
        says
    };
    assert!(!first_line(AddedBy::NotKnown));
    // A contact accepted from a request is never called added by card.
    assert!(!first_line(AddedBy::Request));
    // The controls.
    assert!(first_line(AddedBy::Card));
    assert!(first_line(AddedBy::Username));
}

#[test]
fn nothing_says_who_can_read_a_chat_whose_keys_are_marked_as_changed() {
    let held = |trust| ContactLine {
        trust,
        ..by_username(1, "Ada")
    };
    for (row, chat) in [
        (ada(Trust::KeysChangedVerified), read(Vec::new())),
        (ada(Trust::KeysChangedNotVerified), read(Vec::new())),
        (held(Trust::KeysChangedNotVerified), read(Vec::new())),
        (ada(Trust::NotVerified), warned()),
    ] {
        let html = Run::at(chatting(row, chat)).html();
        assert!(html.contains("class=\"intro-name\""), "{html}");
        assert!(!html.contains(&say(chat::PRIVATE)), "{html}");
        assert!(!html.contains("intro-private"), "{html}");
    }
    // The control: keys that are not marked have the line, held or not.
    for row in [ada(Trust::NotVerified), held(Trust::NotVerified)] {
        let html = Run::at(chatting(row, read(Vec::new()))).html();
        assert!(html.contains(&say(chat::PRIVATE)), "{html}");
    }
}

#[test]
fn the_field_of_a_message_is_described_by_the_name_in_the_head() {
    let html = Run::at(talking()).html();
    let field = tag_with_class(&html, "composer-input");
    assert!(field.contains("aria-describedby=\"chat-name\""), "{field}");
    assert!(!field.contains("Ada"), "{field}");
    assert_eq!(html.matches("id=\"chat-name\"").count(), 1, "{html}");
}

#[test]
fn the_start_of_a_contact_held_by_username_says_who_can_read_as_for_a_card() {
    let html = Run::at(chatting(by_username(1, "Ada"), read(Vec::new()))).html();
    assert!(html.contains(&say(chat::PRIVATE)), "{html}");
    // Anyone can take a name: no text says that the contact owns it.
    assert!(!html.contains("owner of"), "{html}");
    let empty = html
        .find("class=\"intro-empty\"")
        .expect("the request line");
    let line = &html[empty..];
    assert!(line.contains(&say(chat::HELD_EMPTY)), "{html}");
    // A contact added by card has the usual line, and nothing about a first
    // message once the library has one of it.
    let usual = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new()))).html();
    assert!(usual.contains(&say(chat::PRIVATE)), "{usual}");
    assert!(!usual.contains("intro-empty"), "{usual}");
    assert!(!usual.contains("as a request"), "{usual}");
}

#[test]
fn the_head_of_a_contact_held_by_username_says_not_verified() {
    let html = Run::at(chatting(by_username(1, "Ada"), read(Vec::new()))).html();
    assert!(html.contains("class=\"chip warn\""), "{html}");
    assert!(html.contains("Not verified"), "{html}");
    // A contact added by card says the same.
    let usual = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new()))).html();
    assert!(usual.contains("Not verified"), "{usual}");
}

#[test]
fn a_chat_says_who_can_read_it_and_whether_that_person_is_verified_in_one_view() {
    let wordings = [
        (
            Language::ENGLISH,
            "Only you and whoever holds this account can read the messages of this chat. \
             Only the safety number proves who that is.",
            ["Not verified", "Verified"],
        ),
        (
            Language::SPANISH,
            "Solo tú y quien tiene esta cuenta podéis leer los mensajes de este chat. \
             Solo el número de seguridad demuestra quién es.",
            ["Sin verificar", "Verificado"],
        ),
    ];
    for (language, readers, [not_verified, verified]) in wordings {
        for (row, chip, other) in [
            (ada(Trust::NotVerified), not_verified, verified),
            (by_username(1, "Ada"), not_verified, verified),
            (ada(Trust::Verified), verified, not_verified),
        ] {
            let html = Run::speaking(chatting(row, read(Vec::new())), language).html();
            assert_eq!(html.matches(readers).count(), 1, "{html}");
            let head = html.find("class=\"chat-head\"").expect("the head");
            let head = html[head..].split("</header>").next().expect("its end");
            assert!(head.contains(&format!("{chip}</span>")), "{chip}: {head}");
            assert!(
                !head.contains(&format!("{other}</span>")),
                "{other}: {head}"
            );
        }
    }
}

#[test]
fn the_note_of_a_held_contact_stays_beside_a_sent_line_and_goes_with_its_first_message() {
    let html = Run::at(own_messages(by_username(1, "Ada"), &[Delivery::Sent])).html();
    assert!(html.contains(">Sent<"), "{html}");
    assert!(html.contains(NO_MESSAGE_YET), "{html}");
    // Only the note has the word: "can be accepted".
    assert_eq!(html.matches("accepted").count(), 1, "{html}");
    // A message from the contact, in the history or not stored, removes it,
    // and the request line under the start card goes with it.
    let answered = chatting(
        by_username(1, "Ada"),
        read(vec![
            line(0, Direction::Sent, "Hi Ada", NOV_12_0905),
            line(1, Direction::Received, "Hi Sam", NOV_13_1830),
        ]),
    );
    let html = Run::at(answered).html();
    assert!(!html.contains(NO_MESSAGE_YET), "{html}");
    assert!(!html.contains("as a request"), "{html}");
    let unsaved = with_local(
        chatting(by_username(1, "Ada"), read(Vec::new())),
        vec![LocalLine {
            number: 0,
            text: MessageText::new("Hi Sam".to_owned()),
        }],
    );
    let html = Run::at(unsaved).html();
    assert!(!html.contains(NO_MESSAGE_YET), "{html}");
    // The composer is the same one.
    assert!(html.contains("placeholder=\"Write a message\""), "{html}");
}

#[test]
fn a_request_nobody_answered_says_so_and_never_that_it_was_sent() {
    let html = Run::at(own_messages(by_username(1, "Ada"), &[Delivery::NoAnswer])).html();
    let words = chat_strings::delivery_words(Delivery::NoAnswer, true, false).line;
    assert!(html.contains(&escaped(&say(words))), "{html}");
    assert!(!html.contains(">Sent<"), "{html}");
    assert!(html.contains(NO_MESSAGE_YET), "{html}");
}

#[test]
fn a_held_contact_that_could_not_be_written_to_shows_the_usual_lines_and_try_again() {
    let pending_failed = pending(
        chatting(by_username(1, "Ada"), read(Vec::new())),
        0,
        "Hi Ada",
        Some(SendFault::RecordsDidNotCheck),
    );
    let html = Run::at(pending_failed).html();
    assert!(
        html.contains("This contact’s records did not check out."),
        "{html}"
    );
    assert!(html.contains("Nothing was sent."), "{html}");
    assert!(html.contains(NO_MESSAGE_YET), "{html}");
    let refused = composing(
        chatting(by_username(1, "Ada"), read(Vec::new())),
        ComposerPhase::NotStored(StoreFault::Refused(SendFault::Refused)),
    );
    let html = Run::at(refused).html();
    assert!(
        html.contains("A node did not give the answer that this message needs. Try again later."),
        "{html}"
    );
    assert!(html.contains(NO_MESSAGE_YET), "{html}");
}

#[test]
fn a_history_that_cannot_be_read_says_so_and_sending_is_off() {
    let run = Run::at(faulty(HistoryFault::Damaged));
    let html = run.html();
    assert!(html.contains(&say(chat_strings::DAMAGED.title)), "{html}");
    assert!(
        !run.page.shows_id(FieldForm::Message(key(1)).form()),
        "{html}"
    );
    let run = Run::at(faulty(HistoryFault::Store));
    assert!(
        run.html().contains("The messages could not be read"),
        "{}",
        run.html()
    );
    assert!(run.page.shows_id(FieldForm::Message(key(1)).form()));
}

#[test]
fn keys_that_changed_on_a_contact_not_verified_warn_over_the_composer() {
    let run = Run::at(chatting(
        ada(Trust::KeysChangedNotVerified),
        read(Vec::new()),
    ));
    let notice = trust_strings::keys_changed(Trust::KeysChangedNotVerified).expect("a notice");
    assert!(
        run.html().contains(&escaped(&say(notice.title))),
        "{}",
        run.html()
    );
    assert!(run.page.shows_id(FieldForm::Message(key(1)).form()));
}

#[test]
fn the_warning_on_changed_keys_has_the_button_that_opens_the_comparison() {
    let form = format!(
        "form=\"{}\"",
        ShellControl::Compare.form().unwrap_or_default()
    );
    // With and without a paused message; the composer stays.
    for states in [&[][..], &[Delivery::Paused]] {
        let mut run = Run::at(own_messages(ada(Trust::KeysChangedNotVerified), states));
        let html = run.html();
        assert_eq!(html.matches(&form).count(), 1, "{html}");
        assert!(html.contains("class=\"button neutral small\""), "{html}");
        assert!(run.page.shows_id(FieldForm::Message(key(1)).form()));
        assert!(run.press(ShellControl::Compare));
        let Main::Contact(details) = run.model().main().clone() else {
            panic!("the details: {:?}", run.model().main());
        };
        assert_eq!((details.account, details.check), (key(1), Check::Typing));
    }
    // The control: with the keys that are held there is no warning.
    let html = Run::at(talking()).html();
    assert!(!html.contains(&form), "{html}");
}

#[test]
fn only_the_newest_paused_message_is_loud_and_none_has_a_button() {
    const PARTLY: Delivery = Delivery::Partly(Rest::Paused);
    let why = [
        "The keys of this contact changed. Compare the number first.",
        "Las claves de este contacto cambiaron. Compara primero el número.",
    ];
    let whole = ["This message is paused.", "Este mensaje está en pausa."];
    let part = [
        "This message is paused for some of the places where this person uses Pigeon Swarm.",
        "Este mensaje está en pausa para algunos de los sitios donde esta persona usa Pigeon Swarm.",
    ];
    for (states, wholes, parts) in [
        (&[Delivery::Paused; 3][..], 3, 0),
        (&[Delivery::Paused, PARTLY], 1, 1),
        (&[PARTLY, Delivery::Waiting, Delivery::Sent], 0, 1),
    ] {
        for trust in [Trust::KeysChangedVerified, Trust::KeysChangedNotVerified] {
            let shell = own_messages(ada(trust), states);
            for (place, language) in [Language::ENGLISH, Language::SPANISH]
                .into_iter()
                .enumerate()
            {
                let html = drawn_in(shell.clone(), language);
                for (words, times) in [(whole, wholes), (part, parts), (why, 1)] {
                    assert_eq!(html.matches(words[place]).count(), times, "{html}");
                }
                assert_eq!(html.matches("class=\"delivery warn\"").count(), 1);
                for at_place in 0..3 {
                    assert!(!html.contains(&retry_form(at(at_place))), "{html}");
                }
            }
        }
    }
    // The loud line is the one of the newer message, after its text.
    let html = Run::at(own_messages(
        ada(Trust::KeysChangedVerified),
        &[Delivery::Paused, PARTLY],
    ))
    .html();
    let second = html.find("second").expect("the second message");
    let loud = html.find("class=\"delivery warn\"").expect("a loud line");
    assert!(second < loud, "{html}");
}

#[test]
fn a_send_refused_on_a_removed_device_says_so_and_has_no_button() {
    let retry = retry_pending_form(SendTicket::new(0));
    let refused = |fault| Run::at(pending(talking(), 0, "fourth", Some(fault)));
    let run = refused(SendFault::DeviceRemoved);
    let html = run.html();
    assert!(html.contains("This device was removed from your account."));
    assert!(html.contains("Nothing can be sent from it any more."));
    assert!(!run.page.shows_id(&retry), "{html}");
    // The control: a refusal that a new try can end.
    assert!(refused(SendFault::NotSent).page.shows_id(&retry));
}

#[test]
fn no_message_offers_a_second_send_while_the_place_of_a_running_one_is_not_known() {
    let forms = [retry_form(at(1)), retry_pending_form(SendTicket::new(0))];
    for known in [false, true] {
        let mut shell = pending(three_sends(), 0, "fourth", Some(SendFault::NotSent));
        shell = pending(shell, 1, "fifth", None);
        for row in shell.pending.values_mut().flatten() {
            row.known = known;
        }
        let run = Run::at(shell);
        for form in &forms {
            assert_eq!(run.page.shows_id(form), known, "{form}: {}", run.html());
        }
    }
}

#[test]
fn a_message_this_device_could_not_store_says_so() {
    let local = vec![LocalLine {
        number: 0,
        text: MessageText::new("kept here".to_owned()),
    }];
    let html = Run::at(with_local(
        chatting(ada(Trust::NotVerified), read(Vec::new())),
        local,
    ))
    .html();
    assert!(html.contains("kept here"), "{html}");
    assert!(html.contains(&say(chat::NOT_SAVED)), "{html}");
}

#[test]
fn every_refusal_of_a_send_shows_its_own_words() {
    for &fault in SEND_FAULTS {
        let html = Run::at(composing(
            talking(),
            ComposerPhase::NotStored(StoreFault::Refused(fault)),
        ))
        .html();
        let notice = chat_strings::send_fault(fault);
        assert!(
            html.contains(&crate::test_probes::escaped(&say(notice.text))),
            "{fault:?}: {html}"
        );
    }
}

#[test]
fn a_send_that_the_close_of_the_account_cut_is_not_known_and_is_not_offered_again() {
    let empty = own_messages(ada(Trust::NotVerified), &[]);
    let cut = pending(empty, 1, "on its way", Some(SendFault::Closed));
    let run = Run::at(cut);
    let html = run.html();
    assert!(html.contains("on its way"), "{html}");
    for words in [chat::SEND_NOT_KNOWN_TITLE, chat::SEND_NOT_KNOWN_TEXT] {
        assert!(
            html.contains(&crate::test_probes::escaped(&say(words))),
            "{html}"
        );
    }
    for other in [chat::SENT, chat::SEND_NOT_SENT_TITLE] {
        assert!(!html.contains(&format!(">{}<", say(other))), "{html}");
    }
    let retry = retry_pending_form(SendTicket::new(1));
    assert!(!run.page.shows_id(&retry), "{html}");
}

#[test]
fn no_state_of_a_conversation_takes_anything_from_outside_or_has_a_live_part_of_another_kind() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for (name, shell) in every_state() {
            let html = Run::speaking(shell, language).html();
            assert_takes_nothing_from_outside(&html);
            assert_only_user_colours(&html);
            for planted in ["href"].into_iter().chain(OTHER_LIVE_PARTS) {
                assert!(!html.contains(planted), "{name}: {planted} in {html}");
            }
            let ids: Vec<&str> = html
                .split(" id=\"")
                .skip(1)
                .filter_map(|rest| rest.split('"').next())
                .collect();
            let unique: BTreeSet<&str> = ids.iter().copied().collect();
            assert_eq!(ids.len(), unique.len(), "{name}: {ids:?}");
        }
    }
}

#[test]
fn every_class_of_a_conversation_has_a_rule_in_the_style_sheet() {
    let sheet = sheet();
    for (name, shell) in every_state() {
        for class in classes_of(&Run::at(shell).html()) {
            assert!(has_rule_for(&sheet, &class), "{name}: no rule for .{class}");
        }
    }
}

/// Checks that the page stops each press on a control of each of `states`.
#[track_caller]
fn assert_every_press_is_stopped(states: Vec<(String, Shell)>) {
    let mut presses = 0;
    for (name, shell) in states {
        for control in Run::at(shell.clone()).shown() {
            let mut run = Run::at(shell.clone());
            assert!(run.press(control), "{name}: {control:?} left the page");
            presses += 1;
        }
    }
    assert!(presses > 20, "{presses}");
}

// One test for each part. A new part breaks each of these patterns: add its test too.

#[test]
fn every_press_in_a_chat_is_stopped_before_the_webview_navigates() {
    let [chats, _, _, _, _, _, _] = parts();
    assert_every_press_is_stopped(chats);
}

#[test]
fn every_press_in_the_deletion_and_the_privacy_and_requests_pages_is_stopped_too() {
    let [_, privacy, _, _, _, _, _] = parts();
    assert_every_press_is_stopped(privacy);
}

#[test]
fn every_press_in_the_nodes_page_is_stopped_too() {
    let [_, _, nodes, _, _, _, _] = parts();
    assert_every_press_is_stopped(nodes);
}

#[test]
fn every_press_in_the_account_devices_and_security_pages_is_stopped_too() {
    let [_, _, _, account, _, _, _] = parts();
    assert_every_press_is_stopped(account);
}

#[test]
fn every_press_in_the_password_page_is_stopped_too() {
    let [_, _, _, _, password, _, _] = parts();
    assert_every_press_is_stopped(password);
}

#[test]
fn every_press_in_the_profile_pages_is_stopped_too() {
    let [_, _, _, _, _, profile, _] = parts();
    assert_every_press_is_stopped(profile);
}

#[test]
fn every_press_in_the_username_page_is_stopped_too() {
    let [_, _, _, _, _, _, username] = parts();
    assert_every_press_is_stopped(username);
}

#[test]
fn the_forms_and_the_end_mark_are_the_only_listeners_of_a_conversation() {
    let mut run = Run::at(three_sends());
    assert!(run.page.submit(&retry_form(at(1)), &[]));
    assert!(type_and_send(&mut run, "hola"));
    assert!(run.press(ShellControl::ChatDetails));
    run.page.redraw();
    let kinds: Vec<&str> = run.page.listener_kinds().into_iter().collect();
    assert_eq!(kinds, ["submit", "visible"]);
}

// ---- planted payloads ------------------------------------------------------

/// The conversation with a contact named `name`, at `trust`.
fn named(name: &str, trust: Trust, chat: Conversation) -> Shell {
    let row = ContactLine {
        name: ContactName::chosen(name.to_owned()),
        trust,
        ..contact(1, "x")
    };
    chatting(row, chat)
}

#[test]
fn a_received_message_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| {
        Run::at(chatting(
            ada(Trust::NotVerified),
            read(vec![line(0, Direction::Received, text, NOV_12_0905)]),
        ))
        .html()
    });
}

#[test]
fn an_own_message_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| {
        Run::at(chatting(
            ada(Trust::NotVerified),
            read(vec![line(0, Direction::Sent, text, NOV_12_0905)]),
        ))
        .html()
    });
}

#[test]
fn a_message_not_saved_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| {
        let local = vec![LocalLine {
            number: 0,
            text: MessageText::new(text.to_owned()),
        }];
        Run::at(with_local(
            chatting(ada(Trust::NotVerified), read(Vec::new())),
            local,
        ))
        .html()
    });
}

#[test]
fn the_name_in_the_head_and_the_first_card_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        Run::at(named(text, Trust::NotVerified, read(Vec::new()))).html()
    });
}

#[test]
fn a_direction_control_in_the_name_of_a_contact_never_reaches_the_conversation() {
    let plain = Run::at(named("Ada", Trust::NotVerified, read(Vec::new()))).html();
    for control in DIRECTION_CONTROLS {
        let name = format!("{control}Ada{control}");
        let html = Run::at(named(&name, Trust::NotVerified, read(Vec::new()))).html();
        assert!(html.contains("<bdi>Ada</bdi>"), "{control:?}: {html}");
        // The page holds exactly the controls it writes itself, as it does
        // for a plain name.
        assert_eq!(
            html.matches(control).count(),
            plain.matches(control).count(),
            "{control:?}: {html}"
        );
    }
}

#[test]
fn the_name_beside_a_failed_delivery_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        let mut shell = three_sends();
        shell.contacts.rows = vec![ContactLine {
            name: ContactName::chosen(text.to_owned()),
            ..ada(Trust::NotVerified)
        }];
        Run::at(shell).html()
    });
}

#[test]
fn the_name_beside_the_hold_bar_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        Run::at(named(text, Trust::KeysChangedVerified, read(Vec::new()))).html()
    });
}

#[test]
fn the_name_beside_the_note_of_a_contact_held_by_username_shows_a_payload_as_text() {
    assert_name_shows_text(|text| {
        let row = ContactLine {
            name: ContactName::chosen(text.to_owned()),
            ..by_username(1, "x")
        };
        Run::at(chatting(row, read(Vec::new()))).html()
    });
}

#[test]
fn a_pending_or_refused_own_message_shows_a_payload_as_text() {
    for failed in [None, Some(SendFault::NotSent)] {
        assert_slot_shows_text(|text| Run::at(pending(talking(), 0, text, failed)).html());
    }
}

#[test]
fn a_link_in_a_message_is_text_that_goes_nowhere() {
    let planted = "see https://planted.example/x and <a href=\"https://planted.example\">here</a>";
    let html = Run::at(chatting(
        ada(Trust::NotVerified),
        read(vec![line(0, Direction::Received, planted, NOV_12_0905)]),
    ))
    .html();
    assert!(!html.contains("<a "), "{html}");
    assert!(!html.contains("href=\""), "{html}");
    assert!(
        html.contains("<p dir=\"auto\">see https://planted.example/x and &#60;a"),
        "{html}"
    );
}

#[test]
fn a_direction_override_in_a_message_ends_with_its_line() {
    let html = Run::at(chatting(
        ada(Trust::NotVerified),
        read(vec![line(
            0,
            Direction::Received,
            "a\u{202e}b\nc",
            NOV_12_0905,
        )]),
    ))
    .html();
    assert!(
        html.contains("<p dir=\"auto\">a\u{202e}b</p><p dir=\"auto\">c</p>"),
        "{html}"
    );
}

#[test]
fn a_message_as_the_view_draws_it_prints_no_text() {
    let chat = read(vec![line(
        0,
        Direction::Received,
        "planted secret",
        NOV_12_0905,
    )]);
    let local = [LocalLine {
        number: 0,
        text: MessageText::new("local secret".to_owned()),
    }];
    let planted = pending_row(0, "pending secret", None);
    let shell = Shell::new();
    let stored = shell.drawn(&chat);
    let none = LeftUnsent::default();
    let printed = format!(
        "{:?}",
        shown_of(&stored, &utc(), &local, &none, &[planted], &chat)
    );
    assert!(!printed.contains("secret"), "{printed}");
}

#[test]
fn a_refused_own_message_never_takes_sent_from_a_stored_one_after_it() {
    // 'a' was refused and stays shown; 'b' went out after it.
    let chat = read(vec![line(1, Direction::Sent, "b", NOV_12_0905)]);
    let refused = pending_row(0, "a", Some(SendFault::Unreachable));
    let shell = Shell::new();
    let none = LeftUnsent::default();
    let shown = shown_of(&shell.drawn(&chat), &utc(), &[], &none, &[refused], &chat);
    let lines: Vec<(Option<Mark>, bool)> = shown
        .iter()
        .map(|one| (one.mark, one.pending.is_some()))
        .collect();
    let sent = Some(Mark::Under(Delivery::Sent));
    assert_eq!(lines, [(sent, false), (None, true)]);
}

// ---- the layout of the design ------------------------------------------------

/// The declarations of the rule `selector`.
#[track_caller]
fn rule(selector: &str) -> String {
    rule_body(&sheet(), selector).unwrap_or_else(|| panic!("no rule {selector}"))
}

/// The opening tag of the first element with the class `class` in `html`.
#[track_caller]
fn tag_with_class<'a>(html: &'a str, class: &str) -> &'a str {
    let at = html
        .find(&format!("class=\"{class}\""))
        .unwrap_or_else(|| panic!("no .{class}: {html}"));
    let start = html[..at].rfind('<').unwrap_or(0);
    let end = at + html[at..].find('>').unwrap_or(0);
    &html[start..=end]
}

#[test]
fn a_send_that_runs_leaves_the_field_on_for_the_next_message() {
    let html = Run::at(pending(talking(), 0, "en camino", None)).html();
    assert!(
        !tag_with_class(&html, "composer-input").contains("disabled"),
        "{html}"
    );
    assert!(
        !tag_with_class(&html, "send-button").contains("disabled"),
        "{html}"
    );
    let ready = Run::at(talking()).html();
    assert!(
        !tag_with_class(&ready, "composer-input").contains("disabled"),
        "{ready}"
    );
}

#[test]
fn the_hold_bar_says_the_words_of_the_design_in_one_row() {
    let mut shell = three_sends();
    shell.contacts.rows = vec![ada(Trust::KeysChangedVerified)];
    let html = Run::at(shell).html();
    assert!(
        html.contains(&format!(
            "<p class=\"hold-text\">{}</p>",
            escaped(&say(trust_strings::HOLD_BAR.text))
        )),
        "{html}"
    );
    assert!(!html.contains("Then compare the number again."), "{html}");
    assert!(
        html.contains(
            "<p class=\"hold-title\">This person’s key may have been stolen or broken</p>"
        ),
        "{html}"
    );
    assert!(
        html.contains("<div class=\"hold-bar\" role=\"note\"><svg class=\"icon icon-22\""),
        "{html}"
    );
    assert!(html.contains("class=\"button primary small\""), "{html}");
    let bar = rule(".hold-bar");
    assert!(!bar.contains("column"), "{bar}");
    for part in [
        "padding: 14px 16px",
        "gap: 14px",
        "border-radius: var(--radius-md)",
        "background: var(--danger-bg)",
        "border: 1px solid var(--danger-edge)",
    ] {
        assert!(bar.contains(part), "{part}: {bar}");
    }
}

#[test]
fn a_first_send_refused_for_changed_keys_shows_the_comparison_and_no_word_to_go_on() {
    let warned = "You can still write";
    let start = || {
        let mut shell = talking();
        shell.contacts.rows = vec![ada(Trust::KeysChangedNotVerified)];
        shell
    };
    let html = Run::at(start()).html();
    assert!(html.contains(warned), "{html}");
    assert!(!html.contains("hold-bar"), "{html}");
    let refused = pending(start(), 7, "hola", Some(SendFault::Paused));
    let html = Run::at(refused.clone()).html();
    assert!(!html.contains(warned), "{html}");
    let bar = format!(
        "form=\"{}\"",
        ShellControl::Compare.form().unwrap_or_default()
    );
    assert!(html.contains("hold-bar") && html.contains(&bar), "{html}");
    // The page of the comparison says the same.
    let mut details = refused;
    let _ = details.apply(ShellEvent::User(UserEvent::ComparePressed));
    let html = Run::at(details).html();
    assert!(!html.contains(warned), "{html}");
    assert!(html.contains("Sending is paused."), "{html}");
}

#[test]
fn a_conversation_runs_from_edge_to_edge_of_the_main_pane() {
    let html = Run::at(talking()).html();
    assert!(html.contains("<main class=\"shell-main flush\">"), "{html}");
    let home = Run::at(open_with(
        me("Sam Rivera", "sam"),
        vec![ada(Trust::NotVerified)],
        0,
    ))
    .html();
    assert!(home.contains("<main class=\"shell-main\">"), "{home}");
    let conversation = rule(".conversation");
    assert!(!conversation.contains("720px"), "{conversation}");
    assert!(!conversation.contains("margin"), "{conversation}");
    assert!(rule(".shell-main.flush").contains("padding: 0"));
    let head = rule(".chat-head");
    assert!(head.contains("height: 60px"), "{head}");
    assert!(head.contains("padding: 0 16px 0 20px"), "{head}");
    assert!(rule(".message").contains("padding: 5px 20px"));
    assert!(rule(".composer-area").contains("padding: 0 16px 16px"));
}

#[test]
fn the_composer_is_the_box_and_the_round_send_button_of_the_design() {
    let html = Run::at(talking()).html();
    let send = format!(
        "<button type=\"submit\" class=\"send-button\" aria-label=\"{}\" data-focus-after=\"message-box-0\"><svg class=\"icon icon-17\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{}\"></path></svg></button>",
        say(chat::SEND),
        IconName::Send.path()
    );
    assert!(html.contains(&send), "{html}");
    assert!(!html.contains(">Send</button>"), "{html}");
    let composer = rule(".composer");
    for part in [
        "height: 52px",
        "padding: 0 8px 0 16px",
        "gap: 4px",
        "border-radius: var(--radius-md)",
        "background: var(--bg-raised)",
    ] {
        assert!(composer.contains(part), "{part}: {composer}");
    }
    assert!(!composer.contains("border:"), "{composer}");
    let button = rule(".send-button");
    for part in [
        "width: 36px",
        "height: 36px",
        "border-radius: var(--radius-pill)",
        "background: var(--brand)",
        "color: var(--text-on-brand)",
    ] {
        assert!(button.contains(part), "{part}: {button}");
    }
    let off = rule(".send-button:disabled, .composer.off .send-button");
    assert!(off.contains("background: var(--bg-field)"), "{off}");
    assert!(off.contains("color: var(--text-3)"), "{off}");
    // The off composer draws Send off, as a picture with no control.
    let held = Run::at(faulty(HistoryFault::Damaged)).html();
    assert!(
        held.contains("<span class=\"send-button\" aria-hidden=\"true\">"),
        "{held}"
    );
}

#[test]
fn the_clock_and_the_day_line_are_in_the_local_time_of_the_device() {
    // 9:05 UTC is 14:35 in UTC+5:30 and 18:30 UTC the next day is 00:00 of the
    // day after: the day line moves with the clock.
    let india = UtcOffset::from_seconds(5 * 3_600 + 30 * 60).expect("a zone");
    let html = Run::at_in_zone(talking(), india).html();
    assert!(html.contains(">14:35<"), "{html}");
    assert!(html.contains(">00:00<"), "{html}");
    assert!(!html.contains("UTC"), "{html}");
    assert!(html.contains(&said_day(NOV_12_0905, india)), "{html}");
    assert!(html.contains("Saturday, 14 November 2026"), "{html}");
    assert!(!html.contains("Friday, 13 November 2026"), "{html}");
}

/// Rule: an instant that `SystemTime` cannot hold shows in UTC, no panic.
/// Home layer: the screen, which turns a stored millisecond count into an
/// instant; the origin is the latest instant, so any addition overflows.
#[test]
fn a_stored_time_that_overflows_the_clock_type_shows_in_utc() {
    // The latest instant of this target's `SystemTime`, found by halving steps.
    let mut latest = SystemTime::UNIX_EPOCH;
    for shift in (0..63).rev() {
        while let Some(next) = latest.checked_add(Duration::from_secs(1 << shift)) {
            latest = next;
        }
    }
    let source = FixedOffset(zone(5));
    assert_eq!(offset_after(&source, latest, 1_000), UtcOffset::UTC);
    assert_eq!(
        offset_after(&source, SystemTime::UNIX_EPOCH, 1_000),
        zone(5)
    );
}

#[test]
fn each_message_takes_the_offset_of_its_own_instant() {
    // The clocks go forward between the two messages: 09:05 UTC at +1 is
    // 10:05, 18:30 UTC at +2 is 20:30.
    let chat = read(vec![
        line(0, Direction::Received, "Hi Sam", NOV_12_0905),
        line(1, Direction::Sent, "Hi Ada", NOV_13_1830),
    ]);
    let source = SpringForward {
        change_ms: NOV_12_0905 + 3_600_000,
    };
    let shell = Shell::new();
    let none = LeftUnsent::default();
    let shown = shown_of(&shell.drawn(&chat), &source, &[], &none, &[], &chat);
    let seen: Vec<(String, UtcOffset)> = shown
        .iter()
        .map(|one| {
            (
                said_clock(one.time_ms.expect("stored"), one.offset),
                one.offset,
            )
        })
        .collect();
    assert_eq!(
        seen,
        [("10:05".to_owned(), zone(1)), ("20:30".to_owned(), zone(2))]
    );
}

#[test]
fn the_name_of_a_contact_in_a_message_has_the_contact_colour() {
    assert!(rule(".message-name").contains("color: var(--text-contact)"));
    assert!(rule(".message.own .message-name").contains("color: var(--text-brand)"));
}

#[test]
fn the_day_line_is_a_label_between_two_dividers() {
    let html = Run::at(talking()).html();
    assert!(
        html.contains(&format!(
            "<div class=\"chat-day\"><p class=\"chat-day-label\">{}</p></div>",
            said_day(NOV_12_0905, UtcOffset::UTC)
        )),
        "{html}"
    );
    let day = rule(".chat-day");
    assert!(day.contains("gap: 12px"), "{day}");
    assert!(day.contains("padding: 10px 20px 6px"), "{day}");
    let rules = rule(".chat-day::before, .chat-day::after");
    assert!(rules.contains("height: 1px"), "{rules}");
    assert!(rules.contains("background: var(--border-soft)"), "{rules}");
}

#[test]
fn chat_details_is_the_icon_button_with_the_panel_glyph() {
    let html = Run::at(talking()).html();
    let at = html
        .find(&format!("aria-label=\"{}\"", say(chat::CHAT_DETAILS)))
        .expect("the button");
    let start = html[..at].rfind("<button").expect("a button");
    let end = at + html[at..].find("</button>").expect("its end");
    let button = &html[start..end];
    assert!(button.contains("class=\"icon-button\""), "{button}");
    assert!(button.contains(IconName::Panel.path()), "{button}");
    assert!(!html.contains("button ghost"), "{html}");
}

#[test]
fn try_again_is_a_small_neutral_button_with_the_retry_icon_beside_the_alert() {
    let html = Run::at(three_sends()).html();
    assert!(
        html.contains(&format!(
            "<button type=\"submit\" class=\"button neutral small\" data-focus-after=\"message-box-0\"><svg class=\"icon icon-17\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{}\"></path></svg>{}</button>",
            IconName::Retry.path(),
            say(crate::text::common::words::TRY_AGAIN)
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<div class=\"delivery failed\"><svg class=\"icon icon-14\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{}\">",
            IconName::Alert.path()
        )),
        "{html}"
    );
    let failed = rule(".delivery.failed");
    assert!(!failed.contains("column"), "{failed}");
    assert!(failed.contains("gap: 8px"), "{failed}");
    assert!(rule(".delivery").contains("font: var(--type-label)"));
    assert!(rule(".button.small").contains("min-height: 34px"));
}

#[test]
fn an_empty_conversation_shows_the_intro_card() {
    let html = Run::at(chatting(ada(Trust::NotVerified), read(Vec::new()))).html();
    assert!(html.contains("<div class=\"intro-card\">"), "{html}");
    assert!(
        html.contains("class=\"avatar avatar-84\" aria-hidden=\"true\" style=\"background-color:#2c5389;\">A</span>"),
        "{html}"
    );
    assert!(
        html.contains("<h3 class=\"intro-name\"><bdi>Ada</bdi></h3>"),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<p class=\"intro-private\"><svg class=\"icon icon-14\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"{}\"></path></svg>",
            IconName::Lock.path()
        )),
        "{html}"
    );
    let card = rule(".intro-card");
    for part in [
        "width: 560px",
        "border-radius: var(--radius-lg)",
        "background: var(--bg-panel)",
        "border: 1px solid var(--border-soft)",
    ] {
        assert!(card.contains(part), "{part}: {card}");
    }
    let talking = Run::at(talking()).html();
    assert!(!talking.contains("intro-card"), "{talking}");
}

// ---- the messages of another own device ------------------------------------

/// The line about the messages of the other devices, in each language.
const OTHER_DEVICES: [(Language, &str); 2] = [
    (
        Language::ENGLISH,
        "Messages that you send from another of your devices are not shown here yet. Messages from before this device was added are not shown either.",
    ),
    (
        Language::SPANISH,
        "Los mensajes que envías desde otro de tus dispositivos todavía no se muestran aquí. Tampoco los anteriores a que añadieras este dispositivo.",
    ),
];

/// `shell` drawn in `language`, with the messages of the client.
fn drawn_in(shell: Shell, language: Language) -> String {
    Run::in_language(
        shell,
        super::held(),
        Some(Tier::SystemLogin),
        UtcOffset::UTC,
        crate::test_probes::catalogue().0,
        language,
    )
    .html()
}

#[test]
fn with_two_active_devices_the_chat_says_what_it_does_not_show() {
    for (language, line) in OTHER_DEVICES {
        let shell = on_devices(&[DeviceState::Active, DeviceState::Active]);
        let html = drawn_in(shell, language);
        assert_eq!(html.matches(line).count(), 1, "{language:?}: {html}");
    }
}

#[test]
fn with_one_active_device_the_chat_says_nothing_of_other_devices() {
    for (language, line) in OTHER_DEVICES {
        let html = drawn_in(on_devices(&[DeviceState::Active]), language);
        assert!(html.contains("class=\"conversation\""), "{html}");
        assert!(!html.contains(line), "{language:?}: {html}");
    }
}
