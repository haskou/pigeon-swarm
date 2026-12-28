// SPDX-License-Identifier: AGPL-3.0-only
//! The kinds of event the shell listens for, over a walk through every
//! control and every runtime event.

use std::collections::VecDeque;

use super::{Run, unpublished};
use crate::model::shell::{MessageKey, Shell};
use crate::port::chat::{ChatEvent, LinkState, MessageText, StartFault};
use crate::port::doubles::chat::{ChatScript, contact, key, request, request_list, request_texts};
use crate::port::first_run::Tier;
use crate::screens::shell::handlers::{
    FieldForm, ShellControl, StrangersPress, found_form, more_form, request_form, row_form,
};

/// The kinds the client may hear at all.
const ALLOWED: [&str; 6] = ["copy", "cut", "keydown", "submit", "toggle", "visible"];

#[test]
fn the_walk_through_the_shell_listens_for_submit_the_copy_of_the_card_the_key_of_its_dialog_and_the_end_mark()
 {
    let script = ChatScript {
        start: Err(StartFault::Unreachable),
        events: VecDeque::from([
            ChatEvent::Unnamed {
                text: MessageText::new("hello".to_owned()),
            },
            ChatEvent::Link(LinkState::Unreachable),
        ]),
        hold: true,
        ..ChatScript::opened()
    };
    let mut run = Run::with(Shell::new(), script, Some(Tier::PasswordOnly));
    run.chat.rewrite(|script| {
        let start = super::report(unpublished(), vec![contact(1, "Ada")]);
        script.contacts = Ok(start.contacts.clone());
        script.start = Ok(start);
    });
    assert!(run.press(ShellControl::RetryStart));
    for control in ShellControl::FIXED {
        // Locking ends the shell: the window goes back to the unlock screen.
        if control == ShellControl::Lock {
            continue;
        }
        if run.page.shows_id(control.form().unwrap_or_default()) {
            assert!(run.press(control), "{control:?}");
        }
    }
    assert!(run.page.submit(&row_form(0), &[]));
    let message = FieldForm::Message(key(1));
    assert!(
        run.page
            .submit(message.form(), &[(message.field(), "hola")])
    );
    assert!(run.press(ShellControl::ChatDetails));
    // The alias dialog of the details, and its one field.
    assert!(run.press(ShellControl::SetAlias));
    let alias = FieldForm::Alias;
    assert!(run.page.submit(alias.form(), &[(alias.field(), "Mum")]));
    // The add flow, both ways, to the card of a contact just added.
    assert!(run.press(ShellControl::NewMessage));
    let search = FieldForm::Search;
    assert!(run.page.submit(search.form(), &[(search.field(), "ana")]));
    assert!(run.page.submit(&found_form(0), &[]));
    assert!(run.press(ShellControl::AddConfirm));
    assert!(run.press(ShellControl::Compare));
    let number = FieldForm::Number;
    assert!(run.page.submit(number.form(), &[(number.field(), "1")]));
    assert!(run.press(ShellControl::Back));
    assert!(run.press(ShellControl::NewMessage));
    assert!(run.press(ShellControl::WayCard));
    let paste = FieldForm::Paste;
    assert!(run.page.submit(paste.form(), &[(paste.field(), "02ab")]));
    assert!(run.press(ShellControl::AddConfirm));
    run.page.redraw();
    let kinds: Vec<&str> = run.page.listener_kinds().into_iter().collect();
    assert!(kinds.iter().all(|kind| ALLOWED.contains(kind)), "{kinds:?}");
    // The add flow of the walk is a dialog: the key is heard there and nowhere else.
    // The end mark of the chat hears whether it is in view.
    assert_eq!(kinds, ["copy", "keydown", "submit", "visible"]);
}

#[test]
fn the_messages_of_a_request_and_the_switch_add_no_kind_of_event() {
    let long = vec!["a line"; crate::text::cut::LINES_PER_PIECE + 1].join("\n");
    let mut script = ChatScript {
        requests: Ok(request_list(vec![request(11, Some("Ana"), 1000)])),
        ..ChatScript::opened()
    };
    let texts = Ok(request_texts(&[(1000, "Hi"), (2000, &long)]));
    script.request_texts.insert(key(11), texts);
    let mut run = Run::with(Shell::new(), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::Requests));
    assert!(run.page.submit(&request_form(0), &[]));
    let more = more_form(MessageKey::Request(1), None);
    assert!(run.page.submit(&more, &[]));
    assert!(run.press(ShellControl::Strangers(StrangersPress::Open)));
    assert!(run.press(ShellControl::Strangers(StrangersPress::Switch)));
    let kinds: Vec<&str> = run.page.listener_kinds().into_iter().collect();
    assert!(kinds.contains(&"submit"), "{kinds:?}");
    assert!(kinds.iter().all(|kind| ALLOWED.contains(kind)), "{kinds:?}");
}
