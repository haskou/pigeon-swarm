// SPDX-License-Identifier: AGPL-3.0-only
//! A received message that found no room in the history: the notice over the
//! composer with the ways to free space, and the row of a chat that is not open.

use super::chats::{every_delivery, wrote};
use super::conversation::{ada, chatting, read, talking};
use super::{NOW_MS, Run, open_with_two, say};
use crate::components::icon::IconName;
use crate::model::shell::{Erase, Shell, ShellEvent};
use crate::port::chat::{
    ChatEvent, ChatRowLine, Delivery, Direction, MessageText, NotSavedWhy, Trust,
};
use crate::port::doubles::chat::{ChatCall, chat_row, contact, key};
use crate::screens::shell::handlers::{ShellControl, row_form};
use crate::test_probes::escaped;
use crate::text::history::{full, keep};
use crate::text::shell::chat;
use crate::text::{Key, Language, NoArgs};

/// The text of the message that was not stored.
const HEARD: &str = "Ring twice";

/// The words of the notice, in English and in Spanish.
const WORDS: [(Language, &str); 2] = [
    (
        Language::ENGLISH,
        "A message you received is shown here but is not saved. You may not be able to read it again after you close or lock Pigeon Swarm, or delete the history of this chat. Free some space, so that the next ones can be saved.",
    ),
    (
        Language::SPANISH,
        "Un mensaje que has recibido se muestra aquí, pero no se ha guardado. Puede que no puedas volver a leerlo después de cerrar o bloquear Pigeon Swarm o de eliminar el historial de este chat. Libera espacio para que se puedan guardar los siguientes.",
    ),
];

/// A message of the contact `from` was not stored, because of `why`.
fn heard(from: u8, why: NotSavedWhy) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::ReceivedNotSaved {
        from: key(from),
        why,
        text: MessageText::new(HEARD.to_owned()),
    })
}

/// `shell` after `event`.
fn after(mut shell: Shell, event: ShellEvent) -> Shell {
    let _moved = shell.apply(event);
    shell
}

/// The states of this part, by name: the notice for each cause, and the row of
/// a contact with no stored message and of one with some.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut stored = open_with_two();
    stored.chats.rows = vec![chat_row(
        contact(2, "Bruno"),
        Direction::Received,
        "Hi",
        NOW_MS,
    )];
    let mut states = vec![
        (
            "row unsaved".to_owned(),
            after(open_with_two(), heard(2, NotSavedWhy::ChatFull)),
        ),
        (
            "row unsaved, with a stored message".to_owned(),
            after(stored, heard(2, NotSavedWhy::HistoryFull)),
        ),
    ];
    for why in [
        NotSavedWhy::ChatFull,
        NotSavedWhy::HistoryFull,
        NotSavedWhy::Other,
    ] {
        states.push((format!("unsaved {why:?}"), after(talking(), heard(1, why))));
    }
    states
}

/// The part of `html` from the notice to the composer.
#[track_caller]
fn notice_of(html: &str) -> &str {
    let from = html
        .find(&escaped(WORDS[0].1))
        .unwrap_or_else(|| panic!("no notice: {html}"));
    let from = html[..from]
        .rfind("<div class=\"composer-area\"")
        .expect("its place");
    let end = html[from..].find("<form").expect("a form after it");
    &html[from..from + end]
}

/// The row of the contact with `name` in the column of `html`.
#[track_caller]
fn row_of<'a>(html: &'a str, name: &str) -> &'a str {
    let rows = (0..2).filter_map(|place| {
        let from = html.find(&format!("<form id=\"{}\"", row_form(place)))?;
        let end = html[from..].find("</form>")?;
        Some(&html[from..from + end])
    });
    let named = format!("<bdi>{name}</bdi>");
    let mut found = rows.filter(|row| row.contains(&named));
    found.next().unwrap_or_else(|| panic!("no {name}: {html}"))
}

#[test]
fn a_message_that_found_no_room_is_told_over_the_composer_with_the_two_ways_out() {
    for (why, title, first, other) in [
        (
            NotSavedWhy::ChatFull,
            full::SEND_CHAT_TITLE,
            full::ACTION_DELETE_THIS,
            full::ACTION_DELETE_ANY,
        ),
        (
            NotSavedWhy::HistoryFull,
            full::SEND_DEVICE_TITLE,
            full::ACTION_DELETE_ANY,
            full::ACTION_DELETE_THIS,
        ),
    ] {
        let mut run = Run::at(talking());
        run.apply(heard(1, why));
        let html = run.html();
        let notice = notice_of(&html);
        let places = [
            say(title),
            escaped(WORDS[0].1),
            say(first),
            say(full::ACTION_KEEP),
        ]
        .map(|part| notice.find(&part));
        assert!(places.iter().all(Option::is_some), "{why:?} {notice}");
        assert!(places.is_sorted(), "{why:?} {notice}");
        assert!(!notice.contains(&say(other)), "{why:?} {notice}");
        // It says nothing of the message, and it is not announced.
        for part in [
            HEARD,
            "Ada",
            "aria-live",
            "role=\"status\"",
            "role=\"alert\"",
        ] {
            assert!(!notice.contains(part), "{why:?} {part}: {notice}");
        }
        // The message and its line stay, and the composer takes the next text.
        assert!(html.contains(HEARD), "{html}");
        assert!(html.contains(&say(chat::NOT_SAVED)), "{html}");
        assert!(html.contains("class=\"composer-input\""), "{html}");
        // Nothing was refused, so nothing says that a message was not sent.
        assert!(
            !html.contains(&escaped(&say(full::SEND_CHAT_TEXT))),
            "{html}"
        );
        assert!(
            !html.contains(&escaped(&say(full::SEND_DEVICE_TEXT))),
            "{html}"
        );
    }
}

#[test]
fn the_notice_has_its_words_in_both_languages() {
    for (language, text) in WORDS {
        for why in [NotSavedWhy::ChatFull, NotSavedWhy::HistoryFull] {
            let html = Run::speaking(after(talking(), heard(1, why)), language).html();
            assert!(html.contains(&escaped(text)), "{why:?} {html}");
        }
    }
}

#[test]
fn any_other_failed_write_leaves_the_line_under_the_message_alone() {
    let mut run = Run::at(talking());
    run.apply(heard(1, NotSavedWhy::Other));
    run.apply(heard(2, NotSavedWhy::Other));
    let html = run.html();
    assert_eq!(html.matches(&say(chat::NOT_SAVED)).count(), 1, "{html}");
    assert!(!html.contains(&escaped(WORDS[0].1)), "{html}");
    assert!(!html.contains(&say(full::ACTION_KEEP)), "{html}");
    assert!(!html.contains("chat-row-state"), "{html}");
}

#[test]
fn a_paused_chat_shows_the_notice_too() {
    let paused = chatting(ada(Trust::KeysChangedVerified), read(Vec::new()));
    let html = Run::at(after(paused, heard(1, NotSavedWhy::ChatFull))).html();
    assert!(html.contains("hold-bar"), "{html}");
    assert!(html.contains(&escaped(WORDS[0].1)), "{html}");
}

#[test]
fn the_buttons_of_the_notice_open_the_ways_out_and_delete_nothing() {
    let mut this = Run::at(after(talking(), heard(1, NotSavedWhy::ChatFull)));
    assert!(this.press(ShellControl::EraseThis));
    assert!(matches!(
        this.model().erase,
        Some(Erase::Asking { with, fault: None }) if with.account == key(1)
    ));
    let mut any = Run::at(after(talking(), heard(1, NotSavedWhy::HistoryFull)));
    assert!(any.press(ShellControl::ErasePick));
    assert_eq!(any.model().erase, Some(Erase::Choosing));
    let mut fewer = Run::at(after(talking(), heard(1, NotSavedWhy::ChatFull)));
    assert!(fewer.press(ShellControl::KeepFewer));
    assert!(fewer.html().contains(&say(keep::CARD)), "{}", fewer.html());
    for run in [this, any, fewer] {
        let calls = run.chat.calls();
        let deletes = |call: &ChatCall| matches!(call, ChatCall::DeleteHistory(_));
        assert!(!calls.iter().any(deletes), "{calls:?}");
    }
}

#[test]
fn the_row_of_a_chat_that_is_not_open_says_it_in_the_place_of_the_message_until_it_opens() {
    let said = format!(
        "<span class=\"chat-row-state-words\">{}</span>",
        say(chat::NOT_SAVED)
    );
    let mut shell = open_with_two();
    shell.chats.rows = vec![chat_row(
        contact(2, "Bruno"),
        Direction::Received,
        "See you",
        NOW_MS,
    )];
    shell.chats.rows[0].unread = 3;
    let mut run = Run::at(shell);
    assert!(row_of(&run.html(), "Bruno").contains("chat-row-new"));
    assert!(row_of(&run.html(), "Bruno").contains("See you"));
    let quiet = row_of(&run.html(), "Ada").to_owned();
    run.apply(heard(2, NotSavedWhy::HistoryFull));
    run.apply(heard(1, NotSavedWhy::ChatFull));
    // Bruno has a stored message and Ada has none: both rows say the same. The
    // number is there only for the three stored ones that are new.
    let three = "<span class=\"chat-row-new\" aria-hidden=\"true\">3</span>";
    for (place, (name, number)) in [("Bruno", true), ("Ada", false)].into_iter().enumerate() {
        let html = run.html();
        let row = row_of(&html, name);
        assert!(row.contains(&row_form(place)), "it keeps its place: {html}");
        assert!(
            row.contains("<span class=\"chat-row-state warn\"><svg"),
            "{row}"
        );
        assert!(row.contains(IconName::Alert.path()), "{row}");
        assert!(row.find(name) < row.find(&said), "{row}");
        // The words are part of the button: they are in its name.
        assert!(row.ends_with("</span></button>"), "{row}");
        for absent in [
            "See you",
            HEARD,
            "chat-row-time",
            "chat-row-preview",
            "aria-live",
            "role=\"status\"",
            "role=\"alert\"",
        ] {
            assert!(!row.contains(absent), "{absent}: {row}");
        }
        assert_eq!(row.contains(three), number, "{name}: {row}");
        assert_eq!(row.contains("chat-row-new"), number, "{name}: {row}");
        assert_eq!(row.contains("3 new messages"), number, "{name}: {row}");
    }
    assert!(!run.html().contains(&escaped(WORDS[0].1)), "{}", run.html());
    assert!(run.page.submit(&row_form(1), &[]));
    let html = run.html();
    assert!(!row_of(&html, "Ada").contains("chat-row-state"), "{html}");
    assert_eq!(
        row_of(&html, "Ada").replace("chat-row open", "chat-row"),
        quiet,
        "{html}"
    );
    assert!(row_of(&html, "Bruno").contains(&said), "{html}");
    notice_of(&html);
}

/// The shell where Bruno's chat has the newest message `row`, and where a
/// received message of the chat found no room.
fn unsaved_after(row: ChatRowLine) -> Shell {
    let mut shell = open_with_two();
    shell.chats.rows = vec![row];
    after(shell, heard(2, NotSavedWhy::HistoryFull))
}

#[test]
fn a_chat_with_a_message_not_sent_and_one_not_saved_says_both() {
    for (language, both) in [
        (Language::ENGLISH, "Unsent · Another message wasn’t saved"),
        (Language::SPANISH, "Sin enviar · Otro mensaje no se guardó"),
    ] {
        for previews in [true, false] {
            let mut shell = unsaved_after(wrote(Delivery::Unconfirmed(None)));
            shell.chats.unsent = vec![contact(2, "Bruno")];
            let html = Run::speaking(shell.with_previews(previews), language).html();
            let row = row_of(&html, "Bruno");
            // The words are read as the name of the button.
            assert!(
                row.contains(&format!(
                    "<span class=\"chat-row-state-words\">{both}</span></span></span></span></button>"
                )),
                "{row}"
            );
            assert!(row.contains("class=\"chat-row-state failed\""), "{row}");
            for absent in ["See you", HEARD, "chat-row-time", "chat-row-preview"] {
                assert!(!row.contains(absent), "{absent}: {row}");
            }
        }
    }
}

#[test]
fn a_message_not_saved_does_not_hide_where_the_newest_own_message_is() {
    for (state, words, _, class) in every_delivery() {
        for previews in [true, false] {
            let shell = unsaved_after(wrote(state)).with_previews(previews);
            let html = Run::at(shell).html();
            let row = row_of(&html, "Bruno");
            let (said, class) = if state == Delivery::Sent {
                (say(chat::NOT_SAVED), "chat-row-state warn")
            } else if class.ends_with("failed") {
                (joined(words), "chat-row-state failed")
            } else {
                (joined(words), "chat-row-state warn")
            };
            assert!(row.contains(&format!(">{said}</span>")), "{state:?}: {row}");
            assert!(row.contains(&format!("\"{class}\"")), "{state:?}: {row}");
            for absent in ["See you", HEARD, "chat-row-time"] {
                assert!(!row.contains(absent), "{state:?} {absent}: {row}");
            }
        }
    }
}

/// The words `words` of an own message beside a received one that was not saved.
fn joined(words: Key<NoArgs>) -> String {
    format!("{} · {}", say(words), say(chat::OTHER_NOT_SAVED))
}
