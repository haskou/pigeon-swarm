// SPDX-License-Identifier: AGPL-3.0-only
//! What takes the keyboard of a chat when a control that had the focus leaves the
//! page: after a send, "Try again" and "Delete message" the message box, and the
//! element around it while the box holds a text or can hold one. The page script
//! goes by the names tested here; it was looked at with real keys in a window on
//! `WebKitGTK`.

use super::add::comparing_states;
use super::contact_devices::{buttons, idle, opened, removed};
use super::conversation::{
    ada, chatting, every_state, own_messages, pending, read, talking, three_sends,
};
use super::details::details;
use super::unsent::left_with;
use super::{Run, held, open_with_two};
use crate::model::shell::{Check, Main, Number, PortAnswer, Shell, ShellEvent, UserEvent};
use crate::port::chat::{Delivery, HistoryFault, NotDeliveredWhy, SendFault, StoreFault, Trust};
use crate::port::doubles::chat::{ChatScript, Waits, at, contact, key, number, row};
use crate::screens::shell::conversation::EMPTY_MARK;
use crate::screens::shell::handlers::{
    FieldForm, delete_pending_form, delete_unsent_form, device_line_form, retry_form,
    retry_pending_form, retry_unsent_form, row_form,
};
use crate::test_probes::visible;
use crate::text::shell::trust;
use crate::text::{Key, Language, NoArgs};

/// The start of every id of a message box.
const BOX: &str = "message-box-";

/// The attribute with the id that takes the focus when an element that has the
/// focus leaves the page.
const FOCUS_AFTER: &str = "data-focus-after";

/// The start tags of `html`.
fn tags(html: &str) -> impl Iterator<Item = &str> {
    html.split('<')
        .filter_map(|part| part.split_once('>').map(|(tag, _)| tag))
}

/// The value of the attribute `name` of `tag`.
fn value<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = tag.split_once(&format!(" {name}=\""))?;
    rest.split('"').next()
}

/// The start tag of the one element of the class `class`.
#[track_caller]
fn of_class<'a>(html: &'a str, class: &str) -> &'a str {
    let mut found = tags(html).filter(|tag| value(tag, "class") == Some(class));
    let tag = found.next().unwrap_or_else(|| panic!("no {class}: {html}"));
    assert!(found.next().is_none(), "two of {class}: {html}");
    tag
}

/// The start tag of the one element that takes the keyboard of the chat.
#[track_caller]
fn takes_the_keys(html: &str) -> &str {
    let mut found = tags(html).filter(|tag| value(tag, "id").is_some_and(|id| id.starts_with(BOX)));
    let tag = found
        .next()
        .unwrap_or_else(|| panic!("nothing takes it: {html}"));
    assert!(found.next().is_none(), "two take it: {html}");
    tag
}

/// What asks for the focus in the main part of the page, by its class.
fn asking(html: &str) -> Vec<Option<&str>> {
    let (_, main) = html.split_once("<main").expect("the main part");
    tags(main)
        .filter(|tag| tag.contains("autofocus=true"))
        .map(|tag| value(tag, "class"))
        .collect()
}

/// Asserts that the message field takes the keyboard, that a key replaces nothing
/// in it, and that nothing asks for the focus.
#[track_caller]
fn assert_the_empty_field_takes_the_keys(html: &str) {
    let tag = takes_the_keys(html);
    assert_eq!(value(tag, "class"), Some("composer-input"), "{tag}");
    assert!(!tag.contains(" value="), "{tag}");
    assert_eq!(asking(html), []);
}

/// Asserts that the element around the message form takes the keyboard, and that
/// the field neither does nor asks for the focus.
#[track_caller]
fn assert_the_element_around_the_form_takes_the_keys(html: &str) {
    let tag = takes_the_keys(html);
    assert_eq!(value(tag, "class"), Some("composer-box"), "{tag}");
    assert_eq!(value(tag, "tabindex"), Some("-1"), "{tag}");
    let field = of_class(html, "composer-input");
    assert_eq!(value(field, "id"), None, "{field}");
    assert!(!field.contains("autofocus=true"), "{field}");
}

/// Asserts that the element around the message form, the field and Send name what
/// takes the keyboard of the chat.
#[track_caller]
fn assert_the_form_names_it(html: &str) {
    let id = value(takes_the_keys(html), "id");
    for class in ["composer-box", "composer-input", "send-button"] {
        let tag = of_class(html, class);
        assert_eq!(value(tag, FOCUS_AFTER), id, "{tag}");
    }
}

/// The page of `shell` where "hola" was typed and sent, while it is being stored.
fn storing(shell: Shell) -> Run {
    let script = ChatScript {
        waits: Waits::Storing,
        ..held()
    };
    let mut run = Run::with(shell, script, None);
    let form = FieldForm::Message(key(1));
    assert!(run.page.submit(form.form(), &[(form.field(), "hola")]));
    run
}

/// The page where "hola" was typed and is stored, and its send runs.
fn stored() -> Run {
    let script = ChatScript {
        waits: Waits::Sent,
        ..held()
    };
    let mut run = Run::with(talking(), script, None);
    let form = FieldForm::Message(key(1));
    assert!(run.page.submit(form.form(), &[(form.field(), "hola")]));
    run
}

/// The answer `fault` of the one send of `run`.
fn refuse(run: &mut Run, fault: SendFault) {
    let ticket = run.model().pending_of(key(1))[0].ticket;
    run.apply(ShellEvent::Port(PortAnswer::Sent {
        to: key(1),
        ticket,
        answer: Err(fault),
    }));
}

/// The page says that the message field is empty, or that it is not.
fn say_empty(run: &mut Run, empty: bool) {
    run.page.send_to(EMPTY_MARK, "visible", visible(empty));
    run.page.redraw();
}

#[test]
fn after_a_send_the_new_empty_field_takes_the_keyboard_from_the_one_it_replaces() {
    let mut run = storing(talking());
    let form = FieldForm::Message(key(1)).form();
    let element = run.page.element(form);
    assert_the_form_names_it(&run.html());
    // The text is still in the field: it is not the one that takes the keyboard.
    assert_the_element_around_the_form_takes_the_keys(&run.html());
    let before = value(takes_the_keys(&run.html()), "id").map(str::to_owned);
    run.chat.end_the_store(Ok(row(700)));
    run.page.redraw();
    let html = run.html();
    assert_ne!(run.page.element(form), element, "a new form for each text");
    assert_the_empty_field_takes_the_keys(&html);
    assert_the_form_names_it(&html);
    assert_eq!(value(takes_the_keys(&html), "id"), before.as_deref());
}

#[test]
fn a_refusal_that_leaves_the_text_in_the_chat_keeps_the_new_field_as_it_is() {
    for fault in [
        SendFault::Unreachable,
        SendFault::OutboxFull,
        SendFault::KeysChanged,
        SendFault::NotSent,
    ] {
        let mut run = stored();
        let form = FieldForm::Message(key(1)).form();
        let element = run.page.element(form);
        refuse(&mut run, fault);
        assert_eq!(run.model().pending_of(key(1)).len(), 1, "{fault:?}");
        assert_eq!(run.page.element(form), element, "{fault:?}");
        assert_the_empty_field_takes_the_keys(&run.html());
    }
}

#[test]
fn a_text_put_back_into_the_field_never_gets_the_focus() {
    for fault in [SendFault::ConversationFull, SendFault::HistoryFull] {
        let mut run = stored();
        refuse(&mut run, fault);
        let html = run.html();
        assert!(html.contains("value=\"hola\""), "{html}");
        assert_the_element_around_the_form_takes_the_keys(&html);
        assert_the_form_names_it(&html);
        assert_eq!(asking(&html), []);
    }
    // One that could not be stored never left the field.
    let mut run = storing(talking());
    run.chat.end_the_store(Err(StoreFault::Full));
    run.page.redraw();
    assert_the_element_around_the_form_takes_the_keys(&run.html());
}

/// The page where a text was put back into the field of the chat of `run`.
fn put_back(run: &mut Run) {
    let form = FieldForm::Message(key(1));
    run.chat.rewrite(|script| script.waits = Waits::Sent);
    assert!(run.page.submit(form.form(), &[(form.field(), "hola")]));
    refuse(run, SendFault::ConversationFull);
    assert!(run.html().contains("value=\"hola\""), "{}", run.html());
}

#[test]
fn the_button_to_the_newest_message_gives_no_focus_to_a_field_with_a_text() {
    for (with_text, asks) in [(false, "composer-input"), (true, "composer-box")] {
        let mut run = Run::at(talking());
        if with_text {
            put_back(&mut run);
        }
        let Main::Conversation(chat) = run.model().main else {
            panic!("a conversation is open");
        };
        let place = chat.end_place().expect("an end mark");
        run.apply(ShellEvent::End {
            place,
            in_view: false,
        });
        run.apply(ShellEvent::User(UserEvent::NewestPressed));
        assert_eq!(asking(&run.html()), [Some(asks)]);
    }
}

#[test]
fn the_last_got_it_gives_no_focus_to_a_field_with_a_text() {
    for (with_text, asks) in [(false, "composer-input"), (true, "composer-box")] {
        let mut run = opened(vec![removed(5, 1)]);
        if with_text {
            put_back(&mut run);
        }
        // The notice of the full chat begins the wait again.
        for _ in 0..2 {
            run.chat.end_the_pause();
            idle(&mut run);
        }
        run.chat
            .rewrite(|script| script.contact_devices = Ok(Vec::new()));
        let form = device_line_form(crate::port::chat::DeviceLineKind::Removed);
        assert!(run.page.submit(form, &[]));
        idle(&mut run);
        let html = run.html();
        assert!(!html.contains("class=\"chat-device"), "{html}");
        assert_eq!(asking(&html), [Some(asks)]);
    }
}

#[test]
fn a_draft_in_the_field_keeps_the_keyboard_of_another_control_out_of_it() {
    let mut run = Run::at(talking());
    assert_the_empty_field_takes_the_keys(&run.html());
    say_empty(&mut run, false);
    assert_the_element_around_the_form_takes_the_keys(&run.html());
    assert_the_form_names_it(&run.html());
    say_empty(&mut run, true);
    assert_the_empty_field_takes_the_keys(&run.html());
}

#[test]
fn each_opening_of_a_chat_has_an_id_of_its_own_that_names_nobody() {
    let mut run = Run::at(open_with_two());
    let mut ids = Vec::new();
    for place in [0, 1, 0] {
        assert!(run.page.submit(&row_form(place), &[]));
        let html = run.html();
        let id = value(takes_the_keys(&html), "id").expect("its id");
        let number = id.strip_prefix(BOX).expect("the start");
        assert!(
            number.parse::<u64>().is_ok_and(|number| number < 10),
            "{id}"
        );
        ids.push(id.to_owned());
    }
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3, "{ids:?}");
}

#[test]
fn every_control_that_names_what_takes_the_focus_names_one_element_of_its_chat() {
    let mut named = 0;
    for (name, shell) in every_state() {
        let html = Run::at(shell).html();
        let got_it = buttons(&html, Language::ENGLISH).len();
        let mut others = 0;
        for id in tags(&html).filter_map(|tag| value(tag, FOCUS_AFTER)) {
            assert_eq!(
                html.matches(&format!(" id=\"{id}\"")).count(),
                1,
                "{name}: {id}"
            );
            if id.starts_with(BOX) {
                assert_eq!(value(takes_the_keys(&html), "id"), Some(id), "{name}");
            } else {
                others += 1;
            }
        }
        assert_eq!(others, got_it, "{name}");
        named += got_it;
    }
    assert!(named > 0, "no state has a line");
}

/// The start tag of the button in the form `form`.
#[track_caller]
fn button_of<'a>(html: &'a str, form: &str) -> &'a str {
    let (_, rest) = html
        .split_once(&format!("<form id=\"{form}\""))
        .unwrap_or_else(|| panic!("no form {form}: {html}"));
    let (_, rest) = rest.split_once("<button ").expect("its button");
    rest.split_once('>').expect("its end").0
}

#[test]
fn try_again_and_delete_message_name_the_message_box() {
    let ticket = crate::model::shell::SendTicket::new(6);
    let of_this_run = pending(talking(), 6, "hola", Some(SendFault::Unreachable));
    let stored = own_messages(
        ada(Trust::NotVerified),
        &[Delivery::NotDelivered(Some(
            NotDeliveredWhy::Unacknowledged,
        ))],
    );
    for (shell, forms) in [
        (
            of_this_run,
            vec![retry_pending_form(ticket), delete_pending_form(ticket)],
        ),
        (
            left_with(&["uno"]),
            vec![retry_unsent_form(0), delete_unsent_form(0)],
        ),
        (stored, vec![retry_form(at(0))]),
    ] {
        let mut run = Run::at(shell);
        for draft in [false, true] {
            say_empty(&mut run, !draft);
            let html = run.html();
            let id = value(takes_the_keys(&html), "id");
            for form in &forms {
                let button = button_of(&html, form);
                assert_eq!(value(button, FOCUS_AFTER), id, "{form}: {button}");
            }
            if draft {
                assert_the_element_around_the_form_takes_the_keys(&html);
            } else {
                assert_the_empty_field_takes_the_keys(&html);
            }
        }
    }
}

#[test]
fn while_there_is_no_form_what_stands_in_its_place_takes_the_keyboard() {
    let mut damaged = read(Vec::new());
    damaged.fault = Some(HistoryFault::Damaged);
    for (shell, class) in [
        (
            chatting(ada(Trust::KeysChangedVerified), read(Vec::new())),
            "hold-words",
        ),
        (chatting(ada(Trust::NotVerified), damaged), "composer off"),
    ] {
        let html = Run::at(shell).html();
        let tag = takes_the_keys(&html);
        assert_eq!(value(tag, "class"), Some(class), "{tag}");
        assert_eq!(value(tag, "tabindex"), Some("-1"), "{tag}");
    }
}

#[test]
fn the_title_of_the_comparison_takes_the_focus_on_the_page_of_the_details_only() {
    let title = |html: &str| of_class(html, "compare-title").to_owned();
    let number = Number::Shown(number());
    let html = Run::at(details(Trust::NotVerified, number, Check::Typing)).html();
    assert!(title(&html).contains("autofocus=true"), "{html}");
    assert_eq!(value(&title(&html), "tabindex"), Some("-1"));
    assert_eq!(asking(&html), [Some("compare-title")]);
    let mut seen = 0;
    for (name, shell) in comparing_states() {
        let html = Run::at(shell).html();
        if html.contains("class=\"compare-title\"") {
            seen += 1;
            assert!(!title(&html).contains("autofocus=true"), "{name}: {html}");
            assert_eq!(value(&title(&html), "tabindex"), None, "{name}");
        }
    }
    assert!(seen > 0, "no card has the comparison");
}

/// The words of `key` in `language`, as the page has them.
fn words(key: Key<NoArgs>, language: Language) -> String {
    let texts = crate::text::Texts::new(crate::test_probes::catalogue().0, language);
    crate::test_probes::escaped(texts.plain(key).as_str())
}

#[test]
fn the_box_does_not_say_that_a_message_can_be_written_when_the_chat_says_that_it_cannot_wait() {
    for (language, text, before) in [
        (
            Language::ENGLISH,
            "Do not trust this chat until you have talked to this person outside Pigeon Swarm.",
            "You can still write",
        ),
        (
            Language::SPANISH,
            "No te fíes de este chat hasta que hayas hablado con esta persona fuera de Pigeon Swarm.",
            "Aún puedes escribir",
        ),
    ] {
        let title = words(trust::KEYS_CHANGED_TITLE, language);
        let changed = || chatting(ada(Trust::KeysChangedNotVerified), read(Vec::new()));
        let html = |shell| Run::speaking(shell, language).html();
        let row = |shell, fault| pending(shell, 6, "hola", Some(fault));
        let here = html(row(changed(), SendFault::KeysChanged));
        assert!(here.contains(text) && here.contains(&title), "{here}");
        assert!(!here.contains(before), "{here}");
        // The same row in the chat of another contact, and another reason.
        let mut elsewhere = row(changed(), SendFault::KeysChanged);
        let rows = elsewhere.pending.remove(&key(1)).expect("the row");
        elsewhere.pending.insert(key(2), rows);
        elsewhere.contacts.rows.push(contact(2, "Bruno"));
        for shell in [changed(), row(changed(), SendFault::Unreachable), elsewhere] {
            let html = html(shell);
            assert!(html.contains(before) && html.contains(&title), "{html}");
            assert!(!html.contains(text), "{html}");
        }
    }
}

#[test]
fn the_sign_of_a_message_stands_beside_the_first_line_of_its_words() {
    use crate::test_probes::{declarations, rule_body};
    let sheet = super::sheet();
    let rule = |selector: &str| {
        let body = rule_body(&sheet, selector).unwrap_or_else(|| panic!("no rule {selector}"));
        declarations(&body)
    };
    let words = rule(".delivery-words");
    for part in ["align-self: flex-start", "max-width: calc(100% - 22px)"] {
        assert!(words.contains(&part.to_owned()), "{words:?}");
    }
    let sign = rule(".delivery > .icon");
    for part in ["flex: none", "align-self: flex-start"] {
        assert!(sign.contains(&part.to_owned()), "{sign:?}");
    }
    // The room is the sign and the gap of the louder lines.
    let loud = rule(".delivery.warn");
    assert!(loud.contains(&"gap: 8px".to_owned()), "{loud:?}");
    // In every state with words of its own the sign is the first child of the line.
    let html = Run::at(three_sends()).html();
    for line in html
        .split("<div class=\"delivery")
        .skip(1)
        .filter(|line| !line.starts_with('-'))
    {
        let (_, rest) = line.split_once('>').expect("the end of the tag");
        assert!(
            rest.starts_with("<svg") || rest.starts_with("<span class=\"icon"),
            "{rest}"
        );
    }
}
