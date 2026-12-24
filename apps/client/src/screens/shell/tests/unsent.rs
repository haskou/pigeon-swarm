// SPDX-License-Identifier: AGPL-3.0-only
//! The messages that were not sent, in a page: what each state says in English
//! and Spanish, what its buttons ask of the port, and that the text of one is
//! drawn as text.

use super::conversation::{ada, chatting, composing, pending, read, talking};
use super::variants::STORE_FAULTS;
use super::{Run, held, open_with, say};
use crate::model::shell::strings::chat::{UNSENT, store_fault};
use crate::model::shell::{ComposerPhase, Conversation, SendTicket, Shell, UnsentDeletion};
use crate::port::chat::{
    DeleteUnsentFault, MessageText, SendFault, StoreFault, Trust, UnsentText, UnsentTexts,
};
use crate::port::doubles::chat::{ChatCall, ChatScript, Waits, contact, key, me, row};
use crate::screens::shell::handlers::{
    FieldForm, delete_pending_form, delete_unsent_form, retry_pending_form, retry_unsent_form,
    row_form,
};
use crate::test_probes::{assert_slot_shows_text, escaped};
use crate::text::history::erase;
use crate::text::shell::chat;
use crate::text::{Key, Language, NoArgs};

/// The words of `key` in `language`, as the page has them.
fn words(key: Key<NoArgs>, language: Language) -> String {
    let texts = crate::text::Texts::new(crate::test_probes::catalogue().0, language);
    escaped(&texts.plain(key).to_string())
}

/// The chat `chat` with the messages `texts`, which were not sent, and with
/// `unreadable` more that cannot be read.
fn unsent(mut chat: Conversation, texts: &[&str], unreadable: usize) -> Conversation {
    let texts = (10..).zip(texts).map(|(place, text)| UnsentText {
        row: row(place),
        text: MessageText::new((*text).to_owned()),
    });
    chat.unsent = UnsentTexts {
        texts: texts.collect(),
        unreadable,
    };
    chat
}

/// The chat with Ada, whose messages `texts` of an earlier run were not sent.
pub(super) fn left_with(texts: &[&str]) -> Shell {
    chatting(ada(Trust::NotVerified), unsent(read(Vec::new()), texts, 0))
}

/// The chat with Ada, whose messages "uno" and "dos" of an earlier run were not
/// sent.
fn left(trust: Trust) -> Shell {
    chatting(ada(trust), unsent(read(Vec::new()), &["uno", "dos"], 0))
}

/// The states of a message that was not sent, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut failed = left(Trust::NotVerified);
    failed.not_deleted.insert(row(10), UnsentDeletion::Failed);
    let unreadable = chatting(ada(Trust::NotVerified), unsent(read(Vec::new()), &[], 2));
    let mut states = vec![
        ("left unsent".to_owned(), left(Trust::NotVerified)),
        ("left paused".to_owned(), left(Trust::KeysChangedVerified)),
        ("not deleted".to_owned(), failed),
        ("unreadable unsent".to_owned(), unreadable),
    ];
    for &fault in STORE_FAULTS {
        states.push((
            format!("not stored {fault:?}"),
            composing(talking(), ComposerPhase::NotStored(fault)),
        ));
    }
    states
}

#[test]
fn a_message_of_an_earlier_run_says_that_it_was_not_sent_and_offers_two_buttons() {
    for (language, title, text, again, delete) in [
        (
            Language::ENGLISH,
            "Not sent.",
            "Pigeon Swarm was locked or closed before this message was sent. It stays on this device until you send it or delete it.",
            "Try again",
            "Delete message",
        ),
        (
            Language::SPANISH,
            "No enviado.",
            "Pigeon Swarm se bloqueó o se cerró antes de enviar este mensaje. Se queda en este dispositivo hasta que lo envíes o lo elimines.",
            "Inténtalo de nuevo",
            "Eliminar mensaje",
        ),
    ] {
        assert_eq!(words(UNSENT.title, language), title);
        assert_eq!(
            words(crate::text::common::words::TRY_AGAIN, language),
            again
        );
        let run = Run::speaking(left(Trust::NotVerified), language);
        let html = run.html();
        for part in [title, text, again, delete] {
            assert_eq!(html.matches(part).count(), 2, "{part}: {html}");
        }
        assert!(html.find("uno") < html.find("dos"), "{html}");
        for form in [0, 1].map(|place| [retry_unsent_form(place), delete_unsent_form(place)]) {
            assert!(form.iter().all(|form| run.page.shows_id(form)), "{html}");
        }
        // Its key stays out of the page.
        assert!(!html.contains(&format!("{:?}", row(10).bytes())), "{html}");
        // While sending is paused it can only be deleted.
        let run = Run::speaking(left(Trust::KeysChangedVerified), language);
        assert!(!run.page.shows_id(&retry_unsent_form(0)), "{}", run.html());
        assert!(run.page.shows_id(&delete_unsent_form(0)), "{}", run.html());
    }
}

#[test]
fn the_two_buttons_name_the_message_to_the_port() {
    let script = ChatScript {
        waits: Waits::Sent,
        ..held()
    };
    let mut run = Run::with(left(Trust::NotVerified), script, None);
    assert!(run.page.submit(&retry_unsent_form(1), &[]));
    assert!(run.page.submit(&delete_unsent_form(0), &[]));
    let calls = run.chat.calls();
    let expected = [
        ChatCall::SendUnsent(key(1), row(11)),
        ChatCall::DeleteUnsent(row(10)),
    ];
    let asked = calls.iter().filter(|call| expected.contains(call));
    assert_eq!(asked.count(), 2, "{calls:?}");
    let html = run.html();
    assert!(!html.contains("uno"), "{html}");
    assert!(html.contains("dos") && html.contains(&say(chat::SENDING)));
}

#[test]
fn a_deletion_that_failed_says_so_under_the_message() {
    for (language, said) in [
        (Language::ENGLISH, "Nothing was removed. Try again."),
        (
            Language::SPANISH,
            "No se ha borrado nada. Inténtalo de nuevo.",
        ),
    ] {
        let script = ChatScript {
            delete_unsent: Err(DeleteUnsentFault::Failed),
            ..held()
        };
        let catalogue = crate::test_probes::catalogue().0;
        let zone = pigeon_platform::utc_offset::UtcOffset::UTC;
        let start = left(Trust::NotVerified);
        let mut run = Run::in_language(start, script, None, zone, catalogue, language);
        assert_eq!(words(erase::FAILED_TEXT, language), said);
        assert!(!run.html().contains(said), "{}", run.html());
        assert!(run.page.submit(&delete_unsent_form(0), &[]));
        let html = run.html();
        assert_eq!(html.matches(said).count(), 1, "{html}");
        assert!(html.contains("uno"), "{html}");
    }
}

#[test]
fn a_message_refused_in_this_run_keeps_its_words_and_can_be_deleted() {
    let refused = pending(talking(), 3, "hola", Some(SendFault::Unreachable));
    let ticket = SendTicket::new(3);
    let mut run = Run::with(refused, held(), None);
    let html = run.html();
    assert!(html.contains(&words(chat::SEND_UNREACHABLE_TEXT, Language::ENGLISH)));
    assert!(!html.contains(&words(chat::UNSENT_TEXT, Language::ENGLISH)));
    assert!(run.page.shows_id(&retry_pending_form(ticket)), "{html}");
    assert!(run.page.submit(&delete_pending_form(ticket), &[]));
    let html = run.html();
    assert!(!html.contains("hola"), "{html}");
    let calls = run.chat.calls();
    assert!(
        calls.contains(&ChatCall::DeleteUnsent(row(700))),
        "{calls:?}"
    );
}

#[test]
fn messages_that_cannot_be_read_are_counted_with_no_button() {
    for (language, count, line) in [
        (
            Language::ENGLISH,
            1,
            "1 message that was not sent cannot be read on this device",
        ),
        (
            Language::ENGLISH,
            3,
            "3 messages that were not sent cannot be read on this device",
        ),
        (
            Language::SPANISH,
            1,
            "1 mensaje que no se envió no se puede leer en este dispositivo",
        ),
        (
            Language::SPANISH,
            3,
            "3 mensajes que no se enviaron no se pueden leer en este dispositivo",
        ),
    ] {
        let chat = unsent(read(Vec::new()), &["uno"], count);
        let run = Run::speaking(chatting(ada(Trust::NotVerified), chat), language);
        let html = run.html();
        // Counted texts isolate their number.
        let plain = html.replace(['\u{2068}', '\u{2069}'], "");
        assert_eq!(plain.matches(line).count(), 1, "{html}");
        assert!(run.page.shows_id(&delete_unsent_form(0)), "{html}");
        assert!(!run.page.shows_id(&delete_unsent_form(1)), "{html}");
    }
    let none = Run::at(left(Trust::NotVerified)).html();
    assert!(!none.contains("cannot be read"), "{none}");
}

#[test]
fn a_text_that_was_not_stored_stays_in_the_field_with_why() {
    let of = |title, text| (title, text);
    for (fault, english, spanish) in [
        (
            StoreFault::Full,
            of(
                "Too many messages are waiting to send.",
                "Send or delete messages that were not sent, or wait until others go out. Then try again.",
            ),
            of(
                "Hay demasiados mensajes esperando para enviarse.",
                "Envía o elimina los mensajes que no se enviaron, o espera a que salgan otros. Luego inténtalo de nuevo.",
            ),
        ),
        (
            StoreFault::NotWritten,
            of(
                "The message could not be saved on this device.",
                "Nothing was sent.",
            ),
            of(
                "No se pudo guardar el mensaje en este dispositivo.",
                "No se ha enviado nada.",
            ),
        ),
    ] {
        for (language, (title, text)) in
            [(Language::ENGLISH, english), (Language::SPANISH, spanish)]
        {
            let notice = store_fault(fault);
            assert_eq!(words(notice.title, language), title);
            assert_eq!(words(notice.text, language), text);
            let script = ChatScript {
                stored: Err(fault),
                ..held()
            };
            let catalogue = crate::test_probes::catalogue().0;
            let zone = pigeon_platform::utc_offset::UtcOffset::UTC;
            let mut run = Run::in_language(talking(), script, None, zone, catalogue, language);
            let form = FieldForm::Message(key(1));
            assert!(run.page.submit(form.form(), &[(form.field(), "hola")]));
            let html = run.html();
            assert!(html.contains(title) && html.contains(text), "{html}");
            assert!(!html.contains(&words(chat::SENDING, language)), "{html}");
        }
    }
}

#[test]
fn the_field_is_read_only_while_its_text_is_stored() {
    let script = ChatScript {
        waits: Waits::Storing,
        ..held()
    };
    let mut run = Run::with(talking(), script, None);
    let form = FieldForm::Message(key(1));
    assert!(!run.html().contains("readonly"), "{}", run.html());
    let element = run.page.element(form.form());
    assert!(run.page.submit(form.form(), &[(form.field(), "hola")]));
    let html = run.html();
    assert!(html.contains("readonly=true"), "{html}");
    assert!(!html.contains(&say(chat::SENDING)), "{html}");
    assert_eq!(
        run.page.element(form.form()),
        element,
        "the text stays in it"
    );
    run.chat.end_the_store(Ok(row(700)));
    run.page.redraw();
    let html = run.html();
    assert!(!html.contains("readonly"), "{html}");
    assert_ne!(run.page.element(form.form()), element);
}

#[test]
fn the_list_says_not_sent_in_the_place_of_the_newest_message() {
    for (language, short) in [
        (Language::ENGLISH, "Not sent"),
        (Language::SPANISH, "No enviado"),
    ] {
        let mut shell = open_with(me("Sam", "sam"), vec![contact(2, "Bruno")], 0);
        shell.chats.unsent = vec![contact(5, "Eve")];
        let run = Run::speaking(shell, language);
        let html = run.html();
        let place = |part: &str| html.find(part).unwrap_or_else(|| panic!("{part}: {html}"));
        assert!(place("Eve") < place(short) && place(short) < place("Bruno"));
        assert_eq!(html.matches(&format!(">{short}<")).count(), 1, "{html}");
        assert!(run.page.shows_id(&row_form(1)), "{html}");
        assert!(!run.page.shows_id(&row_form(2)), "{html}");
    }
}

#[test]
fn an_unsent_message_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| {
        let chat = unsent(read(Vec::new()), &[text], 0);
        Run::at(chatting(ada(Trust::NotVerified), chat)).html()
    });
}

#[test]
fn a_message_that_was_not_sent_prints_no_text() {
    let chat = unsent(read(Vec::new()), &["planted secret"], 0);
    assert!(!format!("{chat:?}").contains("secret"));
}
