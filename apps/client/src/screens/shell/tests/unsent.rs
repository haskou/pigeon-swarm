// SPDX-License-Identifier: AGPL-3.0-only
//! The messages that were not sent, in a page: what each state says in English
//! and Spanish, what its buttons ask of the port, and that the text of one is
//! drawn as text.

use super::conversation::{ada, chatting, composing, pending, read, talking};
use super::variants::STORE_FAULTS;
use super::{Run, held, open_with, say};
use crate::model::first_run::strings::Tone;
use crate::model::shell::strings::chat::{UNSENT, send_fault, store_fault};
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

/// Why a text was not kept while the own node was not reached, with how loud it is
/// and what stands under it: the title and the text, in English and in Spanish.
const NOT_KEPT: [(SendFault, Tone, [&str; 2], [&str; 2]); 13] = [
    (
        SendFault::KeysChanged,
        Tone::Danger,
        [
            "The keys of this contact changed.",
            "Nothing was sent. Compare the number, then try again. Until you do, a new message to this contact cannot wait here to be sent later.",
        ],
        [
            "Las claves de este contacto cambiaron.",
            "No se ha enviado nada. Compara el número y vuelve a intentarlo. Hasta que lo hagas, un mensaje nuevo para este contacto no puede esperar aquí para enviarse más tarde.",
        ],
    ),
    (
        SendFault::Paused,
        Tone::Danger,
        [
            "Sending is paused.",
            "The keys of this contact changed. Compare the number first.",
        ],
        [
            "El envío está en pausa.",
            "Las claves de este contacto cambiaron. Compara primero el número.",
        ],
    ),
    (
        SendFault::NoInbox,
        Tone::Warn,
        [
            "Not sent.",
            "As far as this device knows, it has no inbox at your node yet, so messages cannot wait here to go out. Try again when Pigeon Swarm is connected.",
        ],
        [
            "No enviado.",
            "Hasta donde sabe este dispositivo, aún no tiene una bandeja de entrada en tu nodo, así que los mensajes no pueden esperar aquí para salir. Inténtalo de nuevo cuando Pigeon Swarm esté conectado.",
        ],
    ),
    (
        SendFault::NotAccepted,
        Tone::Warn,
        [
            "You have not accepted this person on this device.",
            "Nothing was sent. Accept their request or add them as a contact, then try again.",
        ],
        [
            "No has aceptado a esta persona en este dispositivo.",
            "No se ha enviado nada. Acepta su solicitud o añádela como contacto y vuelve a intentarlo.",
        ],
    ),
    (
        SendFault::NotAContact,
        Tone::Warn,
        [
            "This person is not in your contacts.",
            "Nothing was sent. To write to this person, add them first.",
        ],
        [
            "Esta persona no está en tus contactos.",
            "No se ha enviado nada. Para escribir a esta persona, añádela primero.",
        ],
    ),
    (
        SendFault::NoDevice,
        Tone::Warn,
        [
            "Not sent.",
            "This device knows of no device of this person that can get messages now. Try again when Pigeon Swarm is connected.",
        ],
        [
            "No enviado.",
            "Este dispositivo no sabe de ningún dispositivo de esta persona que ahora pueda recibir mensajes. Inténtalo de nuevo cuando Pigeon Swarm esté conectado.",
        ],
    ),
    (
        SendFault::ConversationFull,
        Tone::Warn,
        ["This chat is full on this device", "Nothing was sent."],
        [
            "Este chat está lleno en este dispositivo",
            "No se ha enviado nada.",
        ],
    ),
    (
        SendFault::HistoryFull,
        Tone::Warn,
        [
            "The message history of this device is full",
            "Nothing was sent.",
        ],
        [
            "El historial de mensajes de este dispositivo está lleno",
            "No se ha enviado nada.",
        ],
    ),
    (
        SendFault::OutboxFull,
        Tone::Warn,
        [
            "Too many messages are waiting to send.",
            "Wait until some are sent, then try again.",
        ],
        [
            "Hay demasiados mensajes esperando para enviarse.",
            "Espera a que se envíen algunos y vuelve a intentarlo.",
        ],
    ),
    (
        SendFault::DeviceRemoved,
        Tone::Danger,
        [
            "This device was removed from your account.",
            "Nothing can be sent from it any more.",
        ],
        [
            "Este dispositivo se quitó de tu cuenta.",
            "Ya no se puede enviar nada desde él.",
        ],
    ),
    (
        SendFault::Busy,
        Tone::Warn,
        ["Not sent yet.", "Pigeon Swarm was busy. Try again."],
        [
            "Aún no se ha enviado.",
            "Pigeon Swarm estaba ocupado. Inténtalo de nuevo.",
        ],
    ),
    (
        SendFault::StoreFailed,
        Tone::Danger,
        [
            "Not sent.",
            "Pigeon Swarm could not read or write its data on this device. Check that the disk is not full, then try again. If this keeps happening, that data may be damaged.",
        ],
        [
            "No enviado.",
            "Pigeon Swarm no ha podido leer o escribir sus datos en este dispositivo. Comprueba que el disco no esté lleno y vuelve a intentarlo. Si sigue pasando, puede que esos datos estén dañados.",
        ],
    ),
    (
        SendFault::Unclassified,
        Tone::Warn,
        ["Not sent.", "Try again."],
        ["No enviado.", "Inténtalo de nuevo."],
    ),
];

/// What no text of a message that was not kept may say, in lower case: that it will
/// be sent, that the person is offline, or what the person did.
const NEVER_SAID: [&[&str]; 2] = [
    &[
        "will be sent",
        "will send",
        "will go",
        "offline",
        "has not accepted you",
        "refused",
        "ignored",
        "blocked",
    ],
    &[
        "se enviará",
        "enviaremos",
        "saldrá",
        "sin conexión",
        "no te ha aceptado",
        "rechaz",
        "ignorado",
        "bloqueado",
    ],
];

#[test]
fn each_reason_for_which_a_text_was_not_kept_has_its_own_words_in_both_languages() {
    for (fault, tone, english, spanish) in NOT_KEPT {
        assert_eq!(send_fault(fault).tone, tone, "{fault:?}");
        for (language, said, never) in [
            (Language::ENGLISH, english, NEVER_SAID[0]),
            (Language::SPANISH, spanish, NEVER_SAID[1]),
        ] {
            let refused = pending(talking(), 3, "hola", Some(fault));
            let catalogue = crate::test_probes::catalogue().0;
            let zone = pigeon_platform::utc_offset::UtcOffset::UTC;
            let run = Run::in_language(refused, held(), None, zone, catalogue, language);
            let html = run.html();
            for words in said {
                assert!(html.contains(&escaped(words)), "{fault:?} {words}: {html}");
                let words = words.to_lowercase();
                for claim in never {
                    assert!(!words.contains(claim), "{fault:?} {claim}: {words}");
                }
            }
            // The text can be tried again, but not from a removed device.
            let again = run.page.shows_id(&retry_pending_form(SendTicket::new(3)));
            assert_eq!(again, fault != SendFault::DeviceRemoved, "{fault:?}");
        }
    }
}
