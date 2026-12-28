// SPDX-License-Identifier: AGPL-3.0-only
//! Which background task starts when an event asks for nothing: of two that are
//! due the first one of the order, and the other one once the first has its
//! answer.

use super::conversation::{chatting, listed};
use super::requests::{holding, marta};
use super::{moved, port, user};
use crate::model::shell::{PortAnswer, Shell, ShellEffect, ShellEvent, UserEvent, contact_devices};
use crate::port::chat::ChatPage;
use crate::port::doubles::chat::{key, row, slice};
use crate::port::space::{Fullness, Space};

/// The task that starts at an event that asks for nothing.
#[track_caller]
fn next_task(shell: &mut Shell) -> ShellEffect {
    let event = ShellEvent::OverPage(shell.over_page);
    moved(shell, event)
}

/// The chat with Ada, read, with no task due.
#[track_caller]
fn at_rest() -> Shell {
    let mut shell = chatting(listed(), 1, slice(Vec::new()));
    assert_eq!(next_task(&mut shell), ShellEffect::None);
    shell
}

/// [`at_rest`] under the privacy page, which was read.
#[track_caller]
fn on_the_privacy_page() -> Shell {
    let mut shell = at_rest();
    let ShellEffect::LoadSpace { op } = moved(&mut shell, user(UserEvent::SettingsPressed)) else {
        panic!("the space is read first");
    };
    let space = Space {
        fullness: Fullness::of(97, 100),
        keep: None,
    };
    let answer = Ok(space);
    let effect = moved(&mut shell, port(PortAnswer::SpaceLoaded { op, answer }));
    let effect = strangers_read(&mut shell, &effect);
    assert_eq!(effect, ShellEffect::None);
    shell
}

/// Answers `effect`, which must be the read of the setting that refuses strangers,
/// and gives the task that starts then.
#[track_caller]
fn strangers_read(shell: &mut Shell, effect: &ShellEffect) -> ShellEffect {
    let ShellEffect::ReadStrangers { op } = *effect else {
        panic!("not the read of the setting: {effect:?}");
    };
    let answer = Ok(false);
    moved(shell, port(PortAnswer::StrangersRead { op, answer }))
}

#[test]
fn a_mark_starts_before_the_read_of_the_chats_and_the_read_follows() {
    let (with, row) = (key(1), row(7));
    let marked = || {
        let answer = Ok(());
        port(PortAnswer::MarkedShown { with, row, answer })
    };
    let mut shell = at_rest().chats_due();
    shell.marks.due(with, row);
    let effect = next_task(&mut shell);
    assert_eq!(effect, ShellEffect::MarkShown { with, row });
    let effect = moved(&mut shell, marked());
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    // The control: the mark leads to no read by itself.
    let mut shell = at_rest();
    shell.marks.due(with, row);
    let effect = next_task(&mut shell);
    assert_eq!(effect, ShellEffect::MarkShown { with, row });
    assert_eq!(moved(&mut shell, marked()), ShellEffect::None);
}

#[test]
fn the_chats_are_read_before_the_setting_about_strangers_and_the_setting_follows() {
    let chats = || port(PortAnswer::ChatsLoaded(Ok(ChatPage::default())));
    let mut shell = on_the_privacy_page().chats_due().reading_strangers();
    let effect = next_task(&mut shell);
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    let effect = moved(&mut shell, chats());
    assert_eq!(strangers_read(&mut shell, &effect), ShellEffect::None);
    // The control: the chats lead to no read of the setting by themselves.
    let mut shell = on_the_privacy_page().chats_due();
    next_task(&mut shell);
    assert_eq!(moved(&mut shell, chats()), ShellEffect::None);
}

#[test]
fn the_setting_about_strangers_is_read_before_the_texts_of_the_requests_which_follow() {
    let mut shell = holding(vec![marta()]);
    let effect = moved(&mut shell, user(UserEvent::RequestsPressed));
    let effect = strangers_read(&mut shell, &effect);
    let ShellEffect::LoadRequestTexts { request, .. } = effect else {
        panic!("no read of the texts: {effect:?}");
    };
    assert_eq!(request, marta().key());
}

#[test]
fn the_setting_about_strangers_is_read_before_the_devices_of_the_chat_which_follow() {
    let mut shell = contact_devices::woken(&on_the_privacy_page()).reading_strangers();
    let effect = next_task(&mut shell);
    let effect = strangers_read(&mut shell, &effect);
    let ShellEffect::ListContactDevices { with, .. } = effect else {
        panic!("no list of the devices: {effect:?}");
    };
    assert_eq!(with, key(1));
}

#[test]
fn the_texts_of_the_requests_and_the_devices_of_a_chat_are_never_due_together() {
    // One of the two pages is in the main pane, and each task needs its own.
    let requests = holding(vec![marta()]);
    let chat = contact_devices::woken(&chatting(requests.clone(), 1, slice(Vec::new())));
    assert!(chat.due_devices().is_some());
    assert!(chat.due_request_texts().is_none());
    let mut page = requests;
    moved(&mut page, user(UserEvent::RequestsPressed));
    let page = contact_devices::woken(&page);
    assert!(page.due_request_texts().is_some());
    assert!(page.due_devices().is_none());
}
