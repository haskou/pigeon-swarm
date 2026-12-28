// SPDX-License-Identifier: AGPL-3.0-only
//! A dialog holds the shell: while one is open nothing is sent, retried or
//! opened behind it, so the rule does not rest on the page marking the screen
//! inert. Each dialog has its own opening; every one is checked.

use super::conversation::{chatting, listed};
use super::devices::op_of;
use super::keep::{page, save};
use super::nodes::{another_node, question_over};
use super::requests::each_question;
use super::saved_nodes::removal_over;
use super::{moved, refused, user};
use crate::model::shell::{
    Choice, DeviceNamePress, Page, PortAnswer, Refusal, SendTicket, Shell, ShellEffect, ShellEvent,
    UserEvent,
};
use crate::port::chat::{Direction, Findable, MessageText};
use crate::port::devices::DeviceState;
use crate::port::doubles::chat::{device, key, line, own_devices, own_name, row, slice};
use crate::port::username::TypedName;

/// The chat with Ada, one received message read.
fn with_ada() -> Shell {
    chatting(
        listed(),
        1,
        slice(vec![line(0, Direction::Received, "hi", 1)]),
    )
}

/// The details of Ada open.
fn on_ada() -> Shell {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::ContactPressed(key(1))));
    shell
}

/// Each dialog of the shell, open: its name and the shell.
fn each_dialog() -> Vec<(&'static str, Shell)> {
    let mut add = with_ada();
    moved(&mut add, user(UserEvent::AddPressed));
    let mut erase = with_ada();
    moved(&mut erase, user(UserEvent::EraseThisPressed));
    let mut pick = with_ada();
    moved(&mut pick, user(UserEvent::ErasePickPressed));
    let mut removal = on_ada();
    moved(&mut removal, user(UserEvent::DeletePressed));
    let mut alias = on_ada();
    moved(&mut alias, user(UserEvent::AliasPressed));
    let mut keep = page(None);
    moved(&mut keep, save(Choice::Newest, "1,000"));
    // Settings over the chat with Ada, so a send behind the question is refused.
    let node = question_over(with_ada(), &another_node());
    let mut username = with_ada();
    let effect = moved(&mut username, user(UserEvent::UsernamePressed));
    let ShellEffect::LoadUsername { op } = effect else {
        panic!("no read of the username in {effect:?}");
    };
    let held = own_name("sam", Findable::ByName);
    moved(
        &mut username,
        ShellEvent::Port(PortAnswer::UsernameLoaded {
            op,
            answer: Ok(Some(held)),
        }),
    );
    moved(
        &mut username,
        user(UserEvent::UsernameSubmitted {
            typed: TypedName::new("sam".to_owned()),
            findable: Some(Findable::NotPublished),
        }),
    );
    let mut device_name = with_ada();
    moved(&mut device_name, user(UserEvent::SettingsPressed));
    let devices = user(UserEvent::SettingsPagePressed(Page::Devices));
    let op = op_of(&moved(&mut device_name, devices));
    let row = device(1, DeviceState::Active, true);
    let ask = DeviceNamePress::Ask(row.id);
    let answer = Ok(own_devices(vec![row]));
    let loaded = PortAnswer::DevicesLoaded { op, answer };
    moved(&mut device_name, ShellEvent::Port(loaded));
    moved(&mut device_name, user(UserEvent::DeviceName(ask)));
    let mut dialogs = vec![
        ("add", add),
        ("erase this chat", erase),
        ("erase pick", pick),
        ("delete contact", removal),
        ("alias", alias),
        ("the name of a device", device_name),
        ("retention", keep),
        ("use the new node", node),
        ("remove a saved node", removal_over(with_ada())),
        ("stop publishing the username", username),
    ];
    dialogs.extend(each_question());
    dialogs
}

#[test]
fn every_dialog_is_open_for_the_shell_and_covers_it() {
    for (name, shell) in each_dialog() {
        assert!(shell.dialog_open(), "{name}");
        assert!(!shell.uncovered(), "{name}");
    }
    for shell in [with_ada(), on_ada()] {
        assert!(!shell.dialog_open());
        assert!(shell.uncovered());
    }
    // A page of the settings covers the shell too, and is no dialog.
    assert!(!page(None).dialog_open());
    assert!(!page(None).uncovered());
}

#[test]
fn nothing_is_sent_retried_or_opened_behind_an_open_dialog() {
    for (name, shell) in each_dialog() {
        for event in [
            UserEvent::SendSubmitted {
                to: key(1),
                text: MessageText::new("hello".to_owned()),
            },
            UserEvent::RetryPressed(row(0)),
            UserEvent::RetryPendingPressed(SendTicket::new(0)),
            UserEvent::ChatPressed(key(2)),
            UserEvent::SendMessagePressed,
        ] {
            let mut shell = shell.clone();
            let refusal = refused(&mut shell, user(event.clone()));
            assert_eq!(refusal, Refusal::Unexpected, "{name}: {event:?}");
        }
    }
}

#[test]
fn a_message_goes_again_once_the_dialog_is_closed() {
    let mut shell = with_ada();
    moved(&mut shell, user(UserEvent::AddPressed));
    let send = UserEvent::SendSubmitted {
        to: key(1),
        text: MessageText::new("hello".to_owned()),
    };
    refused(&mut shell, user(send.clone()));
    moved(&mut shell, user(UserEvent::CloseAddPressed));
    assert!(!shell.dialog_open());
    let effect = moved(&mut shell, user(send));
    assert!(matches!(effect, ShellEffect::Send { .. }), "{effect:?}");
}
