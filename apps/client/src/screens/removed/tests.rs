// SPDX-License-Identifier: AGPL-3.0-only
//! The screens of a removed device over a scripted chat backend: what they
//! draw, what each control calls, and what they never offer.

use std::cell::RefCell;
use std::rc::Rc;

use dioxus::prelude::*;

use super::deletion::ProfileFolder;
use super::{RemovedControl, RemovedScreen};
use crate::app::{ASSETS, STYLESHEET_PATH};
use crate::model::first_run::LockNote;
use crate::model::first_run::strings::{PASSWORD_ONLY_BANNER, UNKNOWN_PROTECTION_BANNER};
use crate::model::shell::MessageKey;
use crate::port::chat::{
    ChatBackend, ChatPage, ContactLine, ContactName, ContactPage, ContactsCursor, Delivery,
    Direction, EndedWhy, HistoryFault, HistorySlice, ListFault, MessageText, Rest, StoredRequests,
    Trust, UnsentText, UnsentTexts,
};
use crate::port::doubles::chat::{
    ChatCall, ChatDouble, ChatScript, Waits, chat_row, contact, key, line, me, own_line, row,
    slice, told,
};
use crate::port::doubles::{Script, ScriptedBackend};
use crate::port::first_run::Tier;
use crate::screens::first_run::BackendHandle;
use crate::screens::shell::handlers::{more_form, row_form};
use crate::screens::shell::{ChatHandle, OffsetHandle, PreviewsHandle, SendersHandle};
use crate::test_probes::{
    Page, Region, assert_name_shows_text, assert_only_user_colours, assert_slot_shows_text,
    assert_takes_nothing_from_outside, catalogue, classes_of, english, escaped, has_rule_for,
    regions_of, without_comments,
};
use crate::text::common::words as common;
use crate::text::cut::LINES_PER_PIECE;
use crate::text::history::erase;
use crate::text::notices::{kind, seed, this_device};
use crate::text::removed::reading as text;
use crate::text::shell::{chat as chat_text, locking, notice, side};
use crate::text::{Key, Language, NoArgs};

mod alike;
mod deletion;
mod previews;
mod senders;
mod unreadable_chats;

/// The screens of a removed device over a double.
struct Run {
    page: Page,
    chat: Rc<ChatDouble>,
    /// It gives the pause of a question, and nothing else.
    backend: Rc<ScriptedBackend>,
    locked: Rc<RefCell<Vec<LockNote>>>,
    /// How many times the window was told that the data is gone.
    deleted: Rc<RefCell<u32>>,
    /// How many times it was told to read the folder again.
    again: Rc<RefCell<u32>>,
    /// How many times it was told to close.
    closed: Rc<RefCell<u32>>,
}

impl Run {
    /// The first screen, over a double that answers from `script`.
    fn on_the_notice(script: ChatScript, language: Language) -> Self {
        Self::with(script, language, ProfileFolder(None), true)
    }

    /// As [`Run::on_the_notice`], with the profile in `folder`.
    fn with_folder(script: ChatScript, language: Language, folder: ProfileFolder) -> Self {
        Self::with(script, language, folder, true)
    }

    /// As [`Run::on_the_notice`], where the pause of a question ends at once, or
    /// not before the script says so.
    fn with_pause(script: ChatScript, pause_ends: bool) -> Self {
        Self::with(script, Language::DEFAULT, ProfileFolder(None), pause_ends)
    }

    fn with(
        script: ChatScript,
        language: Language,
        folder: ProfileFolder,
        pause_ends: bool,
    ) -> Self {
        Self::protected(
            Some(Tier::PasswordOnly),
            script,
            language,
            folder,
            pause_ends,
            None,
            None,
        )
    }

    /// As [`Run::with`], on a device with the protection `tier`, in a window that
    /// keeps the choice about the last messages in `previews` and the one about the
    /// senders in `senders`.
    fn protected(
        tier: Option<Tier>,
        script: ChatScript,
        language: Language,
        folder: ProfileFolder,
        pause_ends: bool,
        previews: Option<PreviewsHandle>,
        senders: Option<SendersHandle>,
    ) -> Self {
        let chat = Rc::new(ChatDouble::new(script));
        let backend = Rc::new(ScriptedBackend::new(Script {
            pause_ends,
            ..Script::all_good()
        }));
        let locked = Rc::new(RefCell::new(Vec::new()));
        let told: [Rc<RefCell<u32>>; 3] = Default::default();
        let mut page = Page::open_in(catalogue().0, language, {
            let (chat, backend) = (Rc::clone(&chat), Rc::clone(&backend));
            let (locked, told) = (Rc::clone(&locked), told.clone());
            move || {
                let port: Rc<dyn ChatBackend> = chat.clone();
                use_context_provider(|| ChatHandle(port));
                use_context_provider(|| BackendHandle(backend.clone()));
                use_context_provider(|| folder.clone());
                use_context_provider(OffsetHandle::utc);
                if let Some(previews) = previews.clone() {
                    use_context_provider(|| previews);
                }
                if let Some(senders) = senders.clone() {
                    use_context_provider(|| senders);
                }
                let locked = Rc::clone(&locked);
                let on_locked = Callback::new(move |note| locked.borrow_mut().push(note));
                let count = |told: &Rc<RefCell<u32>>| {
                    let told = Rc::clone(told);
                    Callback::new(move |()| *told.borrow_mut() += 1)
                };
                let [on_deleted, on_again, on_close] = told.each_ref().map(count);
                rsx! {
                    RemovedScreen {
                        tier,
                        on_locked,
                        on_deleted,
                        on_again,
                        on_close,
                    }
                }
            }
        });
        page.redraw();
        let [deleted, again, closed] = told;
        Self {
            page,
            chat,
            backend,
            locked,
            deleted,
            again,
            closed,
        }
    }

    /// The stored chats, after "Read the messages on this device".
    fn reading(script: ChatScript) -> Self {
        let mut run = Self::on_the_notice(script, Language::DEFAULT);
        run.press(RemovedControl::Read);
        run
    }

    /// As [`Run::reading`], with the choice about the last messages in `previews`.
    fn reading_over(script: ChatScript, previews: PreviewsHandle) -> Self {
        let mut run = Self::protected(
            Some(Tier::PasswordOnly),
            script,
            Language::DEFAULT,
            ProfileFolder(None),
            true,
            Some(previews),
            None,
        );
        run.press(RemovedControl::Read);
        run
    }

    /// The first stored chat, open, with the choice about the senders in `senders`.
    fn in_chat_over(script: ChatScript, senders: SendersHandle) -> Self {
        let mut run = Self::protected(
            Some(Tier::PasswordOnly),
            script,
            Language::DEFAULT,
            ProfileFolder(None),
            true,
            None,
            Some(senders),
        );
        run.press(RemovedControl::Read);
        run.submit(&row_form(0));
        run
    }

    /// The chat of the row at `place`, open.
    fn in_chat(script: ChatScript, place: usize) -> Self {
        Self::in_chat_in(script, place, Language::DEFAULT)
    }

    /// As [`Run::in_chat`], in `language`.
    fn in_chat_in(script: ChatScript, place: usize, language: Language) -> Self {
        let mut run = Self::on_the_notice(script, language);
        run.press(RemovedControl::Read);
        run.submit(&row_form(place));
        run
    }

    /// Presses `control`.
    fn press(&mut self, control: RemovedControl) {
        self.submit(control.form().expect("a control with a form of its own"));
    }

    /// Submits the form `form`, whose submit must stop before the page
    /// navigates, and draws what follows.
    fn submit(&mut self, form: &str) {
        assert!(self.page.submit(form, &[]), "{form} left the page");
        self.page.redraw();
    }

    fn html(&self) -> String {
        self.page.html()
    }
}

/// The English of a message.
fn say(key: Key<NoArgs>) -> String {
    escaped(&english().plain(key).to_string())
}

/// A profile that stores the contacts `rows` and the history `page`.
fn stored(rows: Vec<ContactLine>, page: HistorySlice) -> ChatScript {
    let mut script = ChatScript::opened();
    script.contacts = Ok(ContactPage {
        rows,
        unreadable: 0,
        more: None,
    });
    script.page = Ok(page);
    script
}

/// A profile with a chat with Alice, verified, and one with Bruno.
fn with_chats() -> ChatScript {
    let alice = ContactLine {
        trust: Trust::Verified,
        ..contact(1, "Alice Martin")
    };
    stored(
        vec![alice, contact(2, "Bruno")],
        slice(vec![
            line(3, Direction::Received, "Are we still on for six?", 1_000),
            line(4, Direction::Sent, "Yes, six is good", 2_000),
        ]),
    )
}

/// The same profile whose list of chats was read too: an own message that
/// waited, and one of Bruno the day after.
fn with_last_messages() -> ChatScript {
    let mut own = chat_row(
        contact(1, "Alice Martin"),
        Direction::Sent,
        "Yes, six is good",
        2_000,
    );
    own.last.delivery = Some(Delivery::Waiting);
    let received = chat_row(
        contact(2, "Bruno"),
        Direction::Received,
        "See you there",
        90_000_000,
    );
    ChatScript {
        chats: Ok(ChatPage {
            rows: vec![received, own],
            ..ChatPage::default()
        }),
        ..with_chats()
    }
}

/// A profile with a chat with Alice whose one own message is in `state`. The
/// runtime says that the app sends it again, which this app never does.
fn with_own_message(state: Delivery) -> ChatScript {
    stored(
        vec![contact(1, "Alice Martin")],
        slice(vec![own_line(0, "I can bring the dessert", told(1, state))]),
    )
}

/// A profile with a chat with Alice whose one message has two pieces.
fn with_a_long_message() -> ChatScript {
    let text = vec!["a line"; LINES_PER_PIECE * 2].join("\n");
    stored(
        vec![contact(1, "Alice Martin")],
        slice(vec![line(0, Direction::Received, &text, 1_000)]),
    )
}

/// The form of "Show more of it" under that message.
fn long_form() -> String {
    more_form(MessageKey::Stored(row(0)), Some(0))
}

/// Every delivery state, and its line in English and Spanish as the page has it.
/// Nobody knows of one that waits whether a node has a copy, and this device
/// never sends it.
const DELIVERY_LINES: [(Delivery, &str, &str); 11] = [
    (
        Delivery::Waiting,
        "It is not known whether it arrived.",
        "No se sabe si llegó.",
    ),
    (
        Delivery::Paused,
        "It is not known whether it arrived.",
        "No se sabe si llegó.",
    ),
    (
        Delivery::Partly(Rest::Paused),
        "It may not have arrived in every place where this person uses Pigeon Swarm.",
        "Puede que no haya llegado a todos los sitios donde esta persona usa Pigeon Swarm.",
    ),
    (
        Delivery::Partly(Rest::Waiting),
        "It may not have arrived in every place where this person uses Pigeon Swarm.",
        "Puede que no haya llegado a todos los sitios donde esta persona usa Pigeon Swarm.",
    ),
    (Delivery::Sent, "Sent", "Enviado"),
    (
        Delivery::Partly(Rest::NoAnswer),
        "No confirmation so far that it arrived in every place where this person uses Pigeon Swarm.",
        "Por ahora no hay confirmación de que haya llegado a todos los sitios donde esta persona usa Pigeon Swarm.",
    ),
    (
        Delivery::Partly(Rest::Lost),
        "It may not have arrived in every place where this person uses Pigeon Swarm.",
        "Puede que no haya llegado a todos los sitios donde esta persona usa Pigeon Swarm.",
    ),
    (
        Delivery::NoAnswer,
        "No confirmation so far. This person may have it.",
        "Sin confirmación por ahora. Puede que esta persona lo tenga.",
    ),
    (
        Delivery::NotKnown,
        "It is not known whether it arrived.",
        "No se sabe si llegó.",
    ),
    (
        Delivery::NotDelivered,
        "Not delivered. This person may not have it.",
        "No entregado. Puede que esta persona no lo tenga.",
    ),
    (
        Delivery::Unconfirmed(None),
        "No confirmation so far. This person may have it.",
        "Sin confirmación por ahora. Puede que esta persona lo tenga.",
    ),
];

/// Every state of the screens, by name.
fn every_state() -> Vec<(&'static str, Run)> {
    let requests = ChatScript {
        stored_requests: StoredRequests::Perhaps,
        ..with_chats()
    };
    let more = ChatScript {
        contacts: Ok(ContactPage {
            rows: vec![contact(1, "Ada")],
            unreadable: 2,
            more: Some(ContactsCursor::new(1)),
        }),
        ..ChatScript::opened()
    };
    let unlisted = ChatScript {
        contacts: Err(ListFault::Store),
        person: None,
        ..ChatScript::opened()
    };
    let unreadable = ChatScript {
        page: Err(HistoryFault::Damaged),
        ..with_chats()
    };
    vec![
        (
            "the notice",
            Run::on_the_notice(with_chats(), Language::DEFAULT),
        ),
        ("no chat open", Run::reading(with_chats())),
        ("last messages", Run::reading(with_last_messages())),
        ("requests", Run::reading(requests)),
        ("no chats", Run::reading(ChatScript::opened())),
        ("more contacts", Run::reading(more)),
        ("contacts not read", Run::reading(unlisted)),
        ("a chat", Run::in_chat(with_chats(), 0)),
        (
            "an empty chat",
            Run::in_chat(stored(vec![contact(1, "Ada")], slice(Vec::new())), 0),
        ),
        ("a chat not read", Run::in_chat(unreadable, 0)),
        ("a long message", Run::in_chat(with_a_long_message(), 0)),
        (
            "a message that waits",
            Run::in_chat(with_own_message(Delivery::Waiting), 0),
        ),
        (
            "a message not delivered",
            Run::in_chat(with_own_message(Delivery::NotDelivered), 0),
        ),
    ]
}

#[test]
fn the_own_messages_of_a_person_who_cannot_be_read_still_say_whose_they_are() {
    let html = Run::in_chat(
        ChatScript {
            person: None,
            ..with_chats()
        },
        0,
    )
    .html();
    assert!(
        html.contains("<span class=\"message-name\"><bdi>You</bdi></span>"),
        "{html}"
    );
    assert!(
        html.contains("<span class=\"avatar avatar-40\" aria-hidden=\"true\">Y</span>"),
        "{html}"
    );
}

#[test]
fn the_removed_screen_says_so_and_reads_nothing_before_it_is_asked() {
    let run = Run::on_the_notice(with_chats(), Language::DEFAULT);
    let html = run.html();
    for key in [
        notice::OPEN_DEVICE_REMOVED_TITLE,
        kind::REMOVED_TEXT,
        this_device::READ,
        seed::LINE,
        side::USER_MENU_LOCK,
    ] {
        assert!(html.contains(&say(key)), "{html}");
    }
    // The heading has the focus, so a key pressed too early does nothing.
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");
    let heading = &html[html.find("<h1").expect("a heading")..];
    let heading = &heading[..heading.find('>').expect("its end")];
    assert!(
        heading.contains("tabindex=\"-1\"") && heading.contains("autofocus"),
        "{heading}"
    );
    assert_eq!(run.chat.calls(), []);
}

#[test]
fn the_button_of_the_removed_screen_opens_the_stored_chats_and_back_returns() {
    let mut run = Run::on_the_notice(with_chats(), Language::DEFAULT);
    run.press(RemovedControl::Read);
    let html = run.html();
    assert!(html.contains(&say(text::BAR)), "{html}");
    assert!(html.contains(&say(seed::LINE)), "{html}");
    assert!(html.contains(&say(text::PICK)), "{html}");
    assert!(html.contains("<bdi>Alice Martin</bdi>"), "{html}");
    assert!(html.contains("<bdi>Bruno</bdi>"), "{html}");
    assert!(html.contains("<bdi>Sam Rivera</bdi>"), "{html}");
    assert!(html.contains(&say(text::STATUS)), "{html}");
    run.press(RemovedControl::Back);
    let html = run.html();
    assert!(html.contains(&say(kind::REMOVED_TEXT)), "{html}");
    assert!(!html.contains(&say(text::BAR)), "{html}");
}

#[test]
fn a_stored_chat_shows_its_messages_and_a_line_in_the_place_of_the_composer() {
    let html = Run::in_chat(with_chats(), 0).html();
    for words in ["Are we still on for six?", "Yes, six is good"] {
        assert!(html.contains(words), "{words}: {html}");
    }
    assert!(html.contains("Verified"), "{html}");
    assert!(
        html.contains(&say(chat_text::SEND_DEVICE_REMOVED_TITLE)),
        "{html}"
    );
    assert!(
        html.contains(&say(chat_text::SEND_DEVICE_REMOVED_TEXT)),
        "{html}"
    );
}

#[test]
fn an_own_message_shows_where_it_is_and_promises_no_sending() {
    let words = |html: &str, own: &str| {
        let line = html
            .split("<p class=\"delivery-line\">")
            .nth(1)
            .and_then(|rest| rest.split("</p>").next());
        assert_eq!(line, Some(own), "{html}");
    };
    for (state, line_en, line_es) in DELIVERY_LINES {
        for (language, line) in [(Language::ENGLISH, line_en), (Language::SPANISH, line_es)] {
            let run = Run::in_chat_in(with_own_message(state), 0, language);
            let html = run.html();
            words(&html, line);
            let words_of = english().in_language(language);
            let retry = escaped(&words_of.plain(common::TRY_AGAIN).to_string());
            assert!(!html.contains(&retry), "{state:?}: {html}");
            for promise in ["keeps trying", "sigue intentándolo", "Waiting", "Esperando"] {
                assert!(!html.contains(promise), "{state:?}: {html}");
            }
            // Nor does it name a second send.
            for more in [
                "delivery-why",
                "If you send it again",
                "Si lo envías otra vez",
            ] {
                assert!(!html.contains(more), "{state:?}: {html}");
            }
            // The page brought the state: nothing else was asked for it.
            assert_eq!(
                run.chat.calls().last(),
                Some(&ChatCall::Page(key(1), None)),
                "{state:?}"
            );
        }
    }
}

#[test]
fn a_message_given_up_says_why_when_the_profile_knows_it() {
    let state = Delivery::Unconfirmed(Some(EndedWhy::Expired));
    let html = Run::in_chat(with_own_message(state), 0).html();
    assert!(html.contains(&say(chat_text::WHY_EXPIRED)), "{html}");
    assert!(html.contains("class=\"delivery warn\""), "{html}");
    // Nothing can be sent again from here, so nothing is said of it.
    let twice = say(chat_text::PARTLY_LOST_MORE);
    assert!(!html.contains(&twice), "{html}");
}

#[test]
fn older_messages_are_read_from_the_oldest_one_shown() {
    let mut run = Run::in_chat(with_chats(), 0);
    run.press(RemovedControl::Older);
    assert_eq!(
        run.chat.calls().last(),
        Some(&ChatCall::Page(
            key(1),
            Some(crate::port::doubles::chat::at(3))
        ))
    );
}

#[test]
fn a_chat_that_is_still_read_says_so_and_is_called_empty_only_once_it_was_read() {
    let empty = stored(vec![contact(1, "Ada")], slice(Vec::new()));
    let html = Run::in_chat(
        ChatScript {
            waits: Waits::Page,
            ..empty.clone()
        },
        0,
    )
    .html();
    assert!(html.contains(&say(chat_text::LOADING)), "{html}");
    assert!(!html.contains(&say(erase::EMPTY)), "{html}");
    let html = Run::in_chat(empty, 0).html();
    assert!(!html.contains(&say(chat_text::LOADING)), "{html}");
    assert!(html.contains(&say(erase::EMPTY)), "{html}");
}

#[test]
fn a_long_message_is_cut_and_the_one_status_region_says_when_all_of_it_is_shown() {
    let mut run = Run::in_chat(with_a_long_message(), 0);
    let html = run.html();
    assert_eq!(html.matches("a line</p>").count(), LINES_PER_PIECE);
    assert!(html.contains(&say(chat_text::CUT_TEXT)), "{html}");
    assert_eq!(html.matches("role=\"status\"").count(), 1, "{html}");
    run.submit(&long_form());
    let html = run.html();
    assert_eq!(html.matches("a line</p>").count(), 2 * LINES_PER_PIECE);
    assert!(!html.contains(&say(chat_text::CUT_TEXT)), "{html}");
    let said = format!("role=\"status\"><p>{}</p>", say(chat_text::CUT_SPOKEN_ALL));
    assert!(html.contains(&said), "{html}");
}

#[test]
fn only_a_chat_has_a_status_region_and_it_is_the_one_of_the_conversation() {
    let mut chats = 0;
    for (name, run) in every_state() {
        let html = run.html();
        let regions = regions_of(&html);
        assert!(regions.window.is_empty(), "{name}: {html}");
        assert!(regions.copy_lines.is_empty(), "{name}: {html}");
        let expected = if html.contains("class=\"chat-stream") {
            chats += 1;
            vec![(Region::Conversation, "")]
        } else {
            Vec::new()
        };
        assert_eq!(regions.others, expected, "{name}: {html}");
    }
    assert!(chats > 0);
}

#[test]
fn no_state_offers_an_action_or_a_field() {
    // Every form of every state is a control that reads, goes back, locks or opens the
    // question before the deletion: no composer, request, contact, username or linking
    // action, and no "Try again" under a message.
    let allowed: Vec<String> = RemovedControl::FIXED
        .iter()
        .filter_map(|control| control.form())
        .map(str::to_owned)
        .chain((0..4).map(row_form))
        .chain([long_form()])
        .collect();
    for (name, run) in every_state() {
        let html = run.html();
        for field in ["<input", "<textarea", "contenteditable", "<select"] {
            assert!(!html.contains(field), "{name}: {field} in {html}");
        }
        for form in html
            .split("<form id=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
        {
            assert!(allowed.iter().any(|id| id == form), "{name}: {form}");
        }
        assert_eq!(
            run.page.listener_kinds().into_iter().collect::<Vec<_>>(),
            ["submit"],
            "{name}"
        );
    }
}

#[test]
fn no_control_calls_anything_but_a_read_of_the_profile_and_the_lock() {
    for (name, mut run) in every_state() {
        let forms: Vec<String> = run
            .html()
            .split("<form id=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .map(str::to_owned)
            .collect();
        for form in forms {
            if run.page.shows_id(&form) {
                run.submit(&form);
            }
        }
        for call in run.chat.calls() {
            assert!(
                matches!(
                    call,
                    ChatCall::OwnPerson
                        | ChatCall::KnownNames
                        | ChatCall::StoredRequests
                        | ChatCall::Chats(..)
                        | ChatCall::Contacts(..)
                        | ChatCall::Page(..)
                        | ChatCall::Lock
                ),
                "{name}: {call:?}"
            );
        }
    }
}

#[test]
fn stored_requests_are_named_only_when_there_may_be_some() {
    for (requests, named) in [
        (StoredRequests::None, false),
        (StoredRequests::Perhaps, true),
    ] {
        let html = Run::reading(ChatScript {
            stored_requests: requests,
            ..with_chats()
        })
        .html();
        assert_eq!(html.contains(&say(text::REQUESTS)), named, "{html}");
    }
}

#[test]
fn a_device_without_chats_says_so_and_one_whose_list_failed_does_not() {
    let none = Run::reading(ChatScript::opened()).html();
    assert!(none.contains(&say(text::NONE_TITLE)), "{none}");
    assert!(none.contains(&say(text::NONE_TEXT)), "{none}");
    let mut script = ChatScript::opened();
    script.contacts = Err(ListFault::Store);
    let failed = Run::reading(script).html();
    assert!(!failed.contains(&say(text::NONE_TITLE)), "{failed}");
    assert!(failed.contains(&say(side::CONTACTS_FAULT)), "{failed}");
}

#[test]
fn lock_closes_the_account_and_goes_back_to_the_unlock_from_both_pages() {
    for reading in [false, true] {
        let mut run = Run::on_the_notice(with_chats(), Language::DEFAULT);
        if reading {
            run.press(RemovedControl::Read);
        }
        run.press(RemovedControl::Lock);
        assert_eq!(run.chat.calls().last(), Some(&ChatCall::Lock));
        assert_eq!(*run.locked.borrow(), [LockNote::default()]);
    }
}

#[test]
fn while_the_account_closes_neither_page_shows_a_chat_or_a_control() {
    for reading in [false, true] {
        let script = ChatScript {
            waits: Waits::Lock,
            ..with_chats()
        };
        let mut run = Run::on_the_notice(script, Language::DEFAULT);
        if reading {
            run.press(RemovedControl::Read);
            assert!(run.html().contains("Bruno"));
        }
        run.press(RemovedControl::Lock);
        let html = run.html();
        for gone in ["Bruno", "<form", "<button"] {
            assert!(!html.contains(gone), "{gone}: {html}");
        }
        assert!(html.contains(&say(locking::TITLE)), "{html}");
        assert!(run.locked.borrow().is_empty());
    }
}

#[test]
fn the_screens_speak_the_language_of_the_page() {
    let html = Run::on_the_notice(with_chats(), Language::SPANISH).html();
    let words = english().in_language(Language::SPANISH);
    for key in [kind::REMOVED_TEXT, this_device::READ, seed::LINE] {
        assert!(
            html.contains(&escaped(&words.plain(key).to_string())),
            "{html}"
        );
    }
}

/// A profile whose chat with Alice holds the message `text`, which was not sent,
/// and `unreadable` more that cannot be read.
fn with_unsent(text: &str, unreadable: usize) -> ChatScript {
    let mut page = slice(vec![line(0, Direction::Received, "hola", 1_000)]);
    page.unsent = Some(UnsentTexts {
        texts: vec![UnsentText {
            row: row(9),
            text: MessageText::new(text.to_owned()),
        }],
        unreadable,
    });
    let alice = contact(1, "Alice Martin");
    ChatScript {
        chats: Ok(ChatPage {
            rows: vec![chat_row(alice.clone(), Direction::Received, "hola", 1_000)],
            unsent: vec![alice.clone()],
            ..ChatPage::default()
        }),
        ..stored(vec![alice], page)
    }
}

#[test]
fn a_removed_device_shows_an_unsent_text_with_nothing_to_press() {
    for (language, title, short, unreadable) in [
        (
            Language::ENGLISH,
            "Not sent.",
            "Not sent",
            "2 messages that were not sent cannot be read on this device",
        ),
        (
            Language::SPANISH,
            "No enviado.",
            "No enviado",
            "2 mensajes que no se enviaron no se pueden leer en este dispositivo",
        ),
    ] {
        let run = Run::in_chat_in(with_unsent("se queda aqui", 2), 0, language);
        let html = run.html();
        for part in [title, "se queda aqui", &format!(">{short}<")] {
            assert_eq!(html.matches(part).count(), 1, "{part}: {html}");
        }
        let plain = html.replace(['\u{2068}', '\u{2069}'], "");
        assert!(plain.contains(unreadable), "{html}");
        // The control: the same chat with no such message has the same buttons.
        let mut without = with_unsent("", 0);
        if let Ok(page) = &mut without.page {
            page.unsent = None;
        }
        let other = Run::in_chat_in(without, 0, language).html();
        assert!(!other.contains(title), "{other}");
        for control in ["<button", "<form", "<input", "<a "] {
            let count = |html: &str| html.matches(control).count();
            assert_eq!(count(&html), count(&other), "{control}: {html}");
        }
        // Nothing says that it can be sent or deleted here.
        for words in [chat_text::UNSENT_TEXT, chat_text::UNSENT_DELETE] {
            let texts = crate::text::Texts::new(catalogue().0, language);
            let said = escaped(&texts.plain(words).to_string());
            assert!(!html.contains(&said), "{html}");
        }
    }
}

#[test]
fn an_unsent_text_of_a_removed_device_shows_a_payload_as_text() {
    assert_slot_shows_text(|text| Run::in_chat(with_unsent(text, 0), 0).html());
}

#[test]
fn a_name_and_a_message_show_a_payload_as_text() {
    let named = |text: &str| ContactLine {
        name: ContactName::chosen(text.to_owned()),
        ..contact(1, "x")
    };
    assert_name_shows_text(|text| {
        Run::reading(stored(vec![named(text)], HistorySlice::default())).html()
    });
    assert_name_shows_text(|text| {
        Run::reading(ChatScript {
            person: Some(me(text, "sam")),
            ..ChatScript::opened()
        })
        .html()
    });
    assert_slot_shows_text(|text| {
        let page = slice(vec![line(0, Direction::Received, text, 0)]);
        Run::in_chat(stored(vec![contact(1, "x")], page), 0).html()
    });
}

#[test]
fn every_class_has_a_rule_and_no_state_takes_anything_from_outside() {
    let sheet = ASSETS
        .iter()
        .find(|asset| asset.path == STYLESHEET_PATH)
        .map(|asset| std::str::from_utf8(asset.bytes).expect("the sheet is text"))
        .expect("the sheet is an asset");
    let sheet = without_comments(sheet);
    for (name, run) in every_state() {
        let html = run.html();
        for class in classes_of(&html) {
            assert!(has_rule_for(&sheet, &class), "{name}: no rule for .{class}");
        }
        assert_takes_nothing_from_outside(&html);
        assert_only_user_colours(&html);
        // The notices of every window stay.
        assert!(html.contains("Development build"), "{name}");
        assert!(
            html.contains("No hardware or system key store protects this account"),
            "{name}"
        );
    }
}

#[test]
fn a_removed_device_has_the_banner_that_its_protection_asks_for() {
    let table = [
        (Some(Tier::Hardware), None),
        (Some(Tier::SystemLogin), None),
        (Some(Tier::PasswordOnly), Some(PASSWORD_ONLY_BANNER)),
        (Some(Tier::Unrecognised), Some(UNKNOWN_PROTECTION_BANNER)),
        (None, Some(UNKNOWN_PROTECTION_BANNER)),
    ];
    for (tier, banner) in table {
        let html = Run::protected(
            tier,
            with_chats(),
            Language::DEFAULT,
            ProfileFolder(None),
            true,
            None,
            None,
        )
        .html();
        for notice in [PASSWORD_ONLY_BANNER, UNKNOWN_PROTECTION_BANNER] {
            assert_eq!(
                html.contains(&say(notice.title)),
                banner == Some(notice),
                "{tier:?}: {html}"
            );
        }
    }
}

#[test]
fn the_way_back_keeps_its_word() {
    let html = Run::reading(with_chats()).html();
    assert!(
        html.contains(&format!("</svg>{}</button>", say(common::BACK))),
        "{html}"
    );
}

#[test]
fn both_screens_of_a_removed_device_link_to_the_guide_of_an_exposed_seed() {
    let mut run = Run::on_the_notice(ChatScript::opened(), Language::DEFAULT);
    let guide = |html: &str| {
        html.split("<button")
            .find(|tag| tag.contains("form=\"notices-guide\""))
            .is_some_and(|tag| tag.contains(&say(seed::HELP_LINK)))
    };
    assert!(guide(&run.html()), "{}", run.html());
    run.press(RemovedControl::Read);
    let html = run.html();
    assert!(html.contains(&say(text::BAR)), "{html}");
    assert!(guide(&html), "{html}");
}

#[test]
fn each_row_shows_the_last_message_of_its_chat_and_when_it_came() {
    let run = Run::reading(with_last_messages());
    let html = run.html();
    let place = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}: {html}"));
    // The newest one first, each with its date.
    assert!(place("See you there") < place("Yes, six is good"), "{html}");
    for time in ["1 Jan 1970", "2 Jan 1970"] {
        assert!(html.contains(time), "{time}: {html}");
    }
    // This device sends nothing: a message that waited is not said to wait.
    assert!(!html.contains("Waiting"), "{html}");
    // Nothing of the row is said to be missing any more.
    assert!(!html.contains("not built"), "{html}");
}

#[test]
fn chats_that_could_not_be_read_say_so() {
    let html = Run::reading(ChatScript {
        chats: Err(ListFault::Store),
        ..with_chats()
    })
    .html();
    assert!(html.contains(&say(side::CHATS_FAULT)), "{html}");
}
