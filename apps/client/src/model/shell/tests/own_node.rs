// SPDX-License-Identifier: AGPL-3.0-only
//! The banner that says another node answers at the address of the saved one:
//! what shows it, what ends it, what never touches it, and its way to the
//! Nodes page.

use super::conversation::{chatting, listed};
use super::link::started;
use super::nodes::{
    NAME, STORED, another_node, nodes_page_over, probed_over, question_over, saved, use_typed,
};
use super::{moved, port, refused, user};
use crate::model::shell::{
    NodeEntryState, Page, PortAnswer, Read, Refusal, Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::chat::{ChatEvent, Delivery, MessageText, NodeAnswer, SendFault, StartFault};
use crate::port::doubles::chat::{key, row, slice, told};
use crate::port::doubles::{node_address, reached_node};
use crate::port::first_run::{NodeRefusal, SavedNode};

/// The report of the runtime that `answer` answered at the address of the node
/// stored as `address`.
fn report(address: &str, answer: NodeAnswer) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::OwnNode {
        node: node_address(address),
        name_and_port: NAME.to_owned(),
        answer,
    })
}

/// `shell` after the runtime said that another node answers for the saved one.
fn replaced(mut shell: Shell) -> Shell {
    let effect = moved(&mut shell, report(STORED, NodeAnswer::Another));
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.own_node.banner(), Some(NAME));
    shell
}

/// A saved node with another name than the one of [`saved`].
fn another_saved() -> SavedNode {
    let reached = reached_node("other.example.org:2049");
    SavedNode::new(
        reached.address().clone(),
        reached.name_and_port().to_owned(),
        reached.id().clone(),
    )
}

/// The page of the settings that is open.
fn page_of(shell: &Shell) -> Option<Page> {
    shell.settings.as_ref().map(|settings| settings.page)
}

#[test]
fn there_is_no_banner_until_the_runtime_reports_another_node() {
    assert_eq!(Shell::new().own_node.banner(), None);
    assert_eq!(listed().own_node.banner(), None);
}

#[test]
fn another_node_shows_the_banner_and_changes_nothing_else() {
    let before = listed();
    let mut after = replaced(before.clone());
    // No effect was asked for (nothing is saved), and the rest of the shell,
    // the saved node of the Nodes page included, is as it was.
    after.own_node = before.own_node.clone();
    assert_eq!(after, before);
}

#[test]
fn the_saved_node_and_its_id_stay_on_the_nodes_page_under_the_banner() {
    let shell = replaced(probed_over(listed(), Err(NodeRefusal::Unreachable)));
    let NodeEntryState::Saved { node, .. } = &shell.nodes.entry else {
        panic!("no saved node: {:?}", shell.nodes.entry);
    };
    assert_eq!(node, &saved());
}

#[test]
fn another_node_shows_the_banner_while_the_account_opens_and_after_the_open_failed() {
    let mut shell = replaced(Shell::new());
    moved(&mut shell, started(Err(StartFault::Unreachable)));
    assert_eq!(shell.own_node.banner(), Some(NAME));
    let mut failed = Shell::new();
    moved(&mut failed, started(Err(StartFault::Unreachable)));
    replaced(failed);
}

#[test]
fn the_banner_goes_once_the_saved_node_answers_again() {
    let mut shell = replaced(listed());
    moved(&mut shell, report(STORED, NodeAnswer::Itself));
    assert_eq!(shell.own_node.banner(), None);
}

#[test]
fn an_answer_of_a_node_with_another_address_does_not_end_the_banner() {
    let mut shell = replaced(listed());
    moved(
        &mut shell,
        report("/dns/x.example.org/tcp/1/p2p/12D3KooWX", NodeAnswer::Itself),
    );
    assert_eq!(shell.own_node.banner(), Some(NAME));
}

#[test]
fn the_saved_node_that_answers_the_nodes_page_ends_the_banner_and_no_other_answer_does() {
    let answered = probed_over(replaced(listed()), Ok(reached_node(STORED)));
    assert_eq!(answered.own_node.banner(), None);
    for refusal in [
        NodeRefusal::Unreachable,
        NodeRefusal::IdChanged,
        NodeRefusal::DifferentNode(another_node()),
    ] {
        let shell = probed_over(replaced(listed()), Err(refusal));
        assert_eq!(shell.own_node.banner(), Some(NAME));
    }
}

#[test]
fn saving_another_node_ends_the_banner_and_a_late_report_of_the_earlier_one_changes_nothing() {
    let mut shell = probed_over(replaced(listed()), Err(NodeRefusal::Unreachable));
    use_typed(&mut shell, "other.example.org:2049");
    assert_eq!(shell.own_node.banner(), None);
    for answer in [NodeAnswer::Another, NodeAnswer::Itself] {
        // `refused` checks that the whole shell is as it was.
        assert_eq!(
            refused(&mut shell, report(STORED, answer)),
            Refusal::Unexpected
        );
    }
    assert_eq!(shell.own_node.banner(), None);
}

#[test]
fn using_the_node_that_answered_ends_the_banner_and_a_late_report_changes_nothing() {
    // The same name and port: only the id tells the two nodes apart.
    let mut shell = question_over(replaced(listed()), &another_node());
    assert_eq!(shell.own_node.banner(), Some(NAME));
    let save = moved(
        &mut shell,
        user(UserEvent::NodeNewConfirmed { ticked: true }),
    );
    let ShellEffect::SaveNode { op, node } = save else {
        panic!("{save:?}");
    };
    assert_eq!(node.name_and_port(), NAME);
    // The press alone ends nothing: the node is not saved yet.
    assert_eq!(shell.own_node.banner(), Some(NAME));
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op,
            answer: Ok(()),
            listed: None,
        }),
    );
    assert_eq!(shell.own_node.banner(), None);
    assert_eq!(
        refused(&mut shell, report(STORED, NodeAnswer::Another)),
        Refusal::Unexpected
    );
}

#[test]
fn a_node_that_could_not_be_saved_leaves_the_banner() {
    let mut shell = question_over(replaced(listed()), &another_node());
    let save = moved(
        &mut shell,
        user(UserEvent::NodeNewConfirmed { ticked: true }),
    );
    let ShellEffect::SaveNode { op, .. } = save else {
        panic!("{save:?}");
    };
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op,
            answer: Err(NodeRefusal::NotSaved),
            listed: None,
        }),
    );
    assert_eq!(shell.own_node.banner(), Some(NAME));
}

#[test]
fn a_report_of_the_first_node_counts_again_once_it_is_saved_again() {
    let mut shell = probed_over(listed(), Err(NodeRefusal::Unreachable));
    use_typed(&mut shell, "other.example.org:2049");
    refused(&mut shell, report(STORED, NodeAnswer::Another));
    use_typed(&mut shell, STORED);
    replaced(shell);
}

#[test]
fn a_nodes_page_that_names_another_saved_node_ends_the_banner_of_the_earlier_one() {
    // After a lock the runtime is on its first node again, in a new shell
    // that does not know of the save before it.
    let (shell, _) = nodes_page_over(replaced(listed()), Some(another_saved()));
    let mut shell = shell;
    assert_eq!(shell.own_node.banner(), None);
    assert_eq!(
        refused(&mut shell, report(STORED, NodeAnswer::Another)),
        Refusal::Unexpected
    );
    // The control: the page that names the reported node leaves its banner.
    let (same, _) = nodes_page_over(replaced(listed()), Some(saved()));
    assert_eq!(same.own_node.banner(), Some(NAME));
}

#[test]
fn a_send_to_a_contact_whose_node_was_not_reached_shows_no_banner() {
    let faults = [
        SendFault::Unreachable,
        SendFault::Refused,
        SendFault::NotSent,
        SendFault::Unclassified,
    ];
    for fault in faults {
        let mut shell = chatting(listed(), 1, slice(vec![]));
        let send = moved(
            &mut shell,
            user(UserEvent::SendSubmitted {
                to: key(1),
                text: MessageText::new("hola".to_owned()),
            }),
        );
        let ShellEffect::Send {
            to,
            text,
            origin,
            ticket,
        } = send
        else {
            panic!("{send:?}");
        };
        moved(
            &mut shell,
            port(PortAnswer::Sent {
                to,
                text,
                origin,
                ticket,
                answer: Err(fault),
            }),
        );
        assert_eq!(shell.own_node.banner(), None, "{fault:?}");
        // The control: the same state of the own node shows it, in this shell.
        replaced(shell);
    }
}

#[test]
fn a_message_its_node_never_took_shows_no_banner() {
    let mut shell = listed();
    moved(
        &mut shell,
        ShellEvent::Runtime(ChatEvent::Delivery {
            with: key(1),
            row: row(0),
            told: told(1, Delivery::NotDelivered(None)),
        }),
    );
    assert_eq!(shell.own_node.banner(), None);
}

#[test]
fn the_way_of_the_banner_opens_the_nodes_page_over_the_chats() {
    let mut shell = replaced(listed());
    let effect = moved(&mut shell, user(UserEvent::NodesPressed));
    assert!(matches!(effect, ShellEffect::ReadNode { .. }), "{effect:?}");
    assert_eq!(page_of(&shell), Some(Page::Nodes));
    assert_eq!(shell.own_node.banner(), Some(NAME));
}

#[test]
fn the_way_of_the_banner_goes_to_the_nodes_page_from_another_page_of_the_settings() {
    let mut shell = replaced(listed());
    moved(&mut shell, user(UserEvent::SettingsPressed));
    assert_eq!(page_of(&shell), Some(Page::Privacy));
    let effect = moved(&mut shell, user(UserEvent::NodesPressed));
    assert!(matches!(effect, ShellEffect::ReadNode { .. }), "{effect:?}");
    assert_eq!(page_of(&shell), Some(Page::Nodes));
}

#[test]
fn the_way_of_the_banner_is_refused_while_a_dialog_is_open() {
    let mut adding = replaced(listed());
    moved(&mut adding, user(UserEvent::AddPressed));
    let mut asking = question_over(replaced(listed()), &another_node());
    for shell in [&mut adding, &mut asking] {
        assert_eq!(
            refused(shell, user(UserEvent::NodesPressed)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn settings_that_opened_at_the_nodes_page_read_the_space_when_privacy_is_first_opened() {
    let mut shell = replaced(listed());
    moved(&mut shell, user(UserEvent::NodesPressed));
    let read = |shell: &Shell| shell.settings.as_ref().expect("open").read;
    assert_eq!(read(&shell), Read::NotAsked);
    let show = |page| user(UserEvent::SettingsPagePressed(page));
    let effect = moved(&mut shell, show(Page::Privacy));
    let ShellEffect::LoadSpace { op } = effect else {
        panic!("{effect:?}");
    };
    assert_eq!(read(&shell), Read::Loading(op));
    assert_eq!(page_of(&shell), Some(Page::Privacy));
    // The next time the space is not read again, only the setting of the page.
    moved(&mut shell, show(Page::Language));
    let effect = moved(&mut shell, show(Page::Privacy));
    assert!(matches!(effect, ShellEffect::ReadStrangers { .. }));
    assert_eq!(read(&shell), Read::Loading(op));
}
