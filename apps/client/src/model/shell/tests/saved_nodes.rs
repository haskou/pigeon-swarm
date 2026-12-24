// SPDX-License-Identifier: AGPL-3.0-only
//! The other saved nodes of the Nodes page: which rows can be removed, the
//! question before a removal, and what its answer does to the page.

use super::conversation::listed;
use super::nodes::{op_of, saved};
use super::{moved, refused, user};
use crate::model::shell::{
    NodeEntryState, NodePlace, NodeQuestion, NodesNews, Page, PortAnswer, Refusal, RemovalPress,
    Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::doubles::{PLANTED_NODE_ID, node_address, reached_node};
use crate::port::first_run::{NodeId, NodeRefusal, NotRemoved, SavedNode};

/// Another saved node than the one of the account.
fn other(host: &str) -> SavedNode {
    SavedNode::new(
        node_address(&format!("/dns/{host}/tcp/2049/p2p/{PLANTED_NODE_ID}")),
        format!("{host}:2049"),
        NodeId::new(PLANTED_NODE_ID.to_owned()),
    )
}

/// The Nodes page opened over `start`, for an account whose node is read as
/// `account`, over a settings file that lists `file`.
fn page_over(
    start: Shell,
    account: Result<Option<SavedNode>, NodeRefusal>,
    file: Vec<SavedNode>,
) -> Shell {
    let mut shell = start;
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let read = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Nodes)),
    );
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::NodeRead {
            op: op_of(&read),
            answer: account,
            listed: Some(file),
        }),
    );
    shell
}

/// A page whose file lists two other nodes, the first before the one of the
/// account.
fn two_others() -> Shell {
    page_over(
        listed(),
        Ok(Some(saved())),
        vec![other("old.example.org"), saved(), other("far.example.org")],
    )
}

/// The question about the first other node, over the shell `start`.
pub(super) fn removal_over(start: Shell) -> Shell {
    let file = vec![other("old.example.org"), saved()];
    let mut shell = page_over(start, Ok(Some(saved())), file);
    moved(
        &mut shell,
        user(UserEvent::NodeRemoval(RemovalPress::Ask(NodePlace::First))),
    );
    shell
}

/// The names of the other saved nodes, in the order of the rows.
fn rows(shell: &Shell) -> Vec<String> {
    let rows = shell.nodes.others();
    rows.map(|(_, node)| node.name_and_port().to_owned())
        .collect()
}

/// The removal of the row at `place`, pressed and confirmed: its effect.
fn confirmed(shell: &mut Shell, place: NodePlace) -> ShellEffect {
    moved(
        shell,
        user(UserEvent::NodeRemoval(RemovalPress::Ask(place))),
    );
    moved(shell, user(UserEvent::NodeRemoval(RemovalPress::Confirm)))
}

#[test]
fn the_node_of_the_account_is_no_row_wherever_the_file_lists_it() {
    for place in 0..3 {
        let mut file = vec![other("old.example.org"), other("far.example.org")];
        file.insert(place, saved());
        let shell = page_over(listed(), Ok(Some(saved())), file);

        assert_eq!(
            rows(&shell),
            ["old.example.org:2049", "far.example.org:2049"]
        );
        assert!(shell.nodes.can_remove());
    }
}

#[test]
fn a_row_with_the_name_of_the_account_node_and_another_id_can_be_removed() {
    let same_name = SavedNode::new(
        node_address("/dns/node.example.org/tcp/2049/p2p/another-id"),
        saved().name_and_port().to_owned(),
        NodeId::new("another-id".to_owned()),
    );
    let file = vec![same_name.clone(), saved()];
    let mut shell = page_over(listed(), Ok(Some(saved())), file);

    let effect = confirmed(&mut shell, NodePlace::First);

    assert!(
        matches!(&effect, ShellEffect::RemoveNode { node, .. } if *node == same_name),
        "{effect:?}"
    );
}

#[test]
fn while_the_node_of_the_account_is_not_known_no_node_can_be_removed() {
    for account in [Ok(None), Err(NodeRefusal::Malformed)] {
        let file = vec![saved(), other("old.example.org")];
        let mut shell = page_over(listed(), account, file);

        assert_eq!(rows(&shell).len(), 2);
        assert!(!shell.nodes.can_remove());
        for place in NodePlace::ALL {
            let press = user(UserEvent::NodeRemoval(RemovalPress::Ask(place)));
            assert_eq!(refused(&mut shell, press), Refusal::Unexpected);
        }
    }
}

#[test]
fn a_place_with_no_row_opens_no_question() {
    let mut shell = two_others();
    let press = user(UserEvent::NodeRemoval(RemovalPress::Ask(NodePlace::Third)));
    assert_eq!(refused(&mut shell, press), Refusal::Unexpected);
}

#[test]
fn nothing_is_removed_before_the_answer_and_keeping_the_node_changes_nothing() {
    let mut shell = two_others();
    let confirm = user(UserEvent::NodeRemoval(RemovalPress::Confirm));
    assert_eq!(refused(&mut shell, confirm), Refusal::Unexpected);
    let before = shell.nodes.clone();

    let press = user(UserEvent::NodeRemoval(RemovalPress::Ask(NodePlace::Second)));
    assert_eq!(moved(&mut shell, press), ShellEffect::None);
    let Some(NodeQuestion::Remove(question)) = shell.nodes.dialog.as_deref() else {
        panic!("{:?}", shell.nodes.dialog);
    };
    assert_eq!(question.node, other("far.example.org"));

    let keep = moved(&mut shell, user(UserEvent::NodeRemoval(RemovalPress::Keep)));
    assert_eq!(keep, ShellEffect::None);
    assert_eq!(shell.nodes, before);
}

#[test]
fn the_question_is_busy_while_the_node_is_removed() {
    let mut shell = two_others();
    confirmed(&mut shell, NodePlace::First);
    for event in [
        UserEvent::NodeRemoval(RemovalPress::Keep),
        UserEvent::NodeRemoval(RemovalPress::Confirm),
    ] {
        assert_eq!(refused(&mut shell, user(event)), Refusal::Busy);
    }
}

#[test]
fn a_node_that_was_removed_leaves_the_list_and_the_page_names_it() {
    let mut shell = two_others();
    let effect = confirmed(&mut shell, NodePlace::First);
    let entry = shell.nodes.entry.clone();

    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::NodeRemoved {
            op: op_of(&effect),
            answer: Ok(()),
            listed: Some(vec![saved(), other("far.example.org")]),
        }),
    );

    assert_eq!(shell.nodes.dialog, None);
    let news = NodesNews::Removed(other("old.example.org"));
    assert_eq!(shell.nodes.news, news);
    assert_eq!(rows(&shell), ["far.example.org:2049"]);
    assert_eq!(shell.nodes.entry, entry);
}

#[test]
fn a_removal_that_was_refused_leaves_the_list_as_it_was() {
    let file = vec![other("old.example.org"), saved(), other("far.example.org")];
    for why in [NotRemoved::NotWritten, NotRemoved::Refused] {
        // A folder that refused the write can refuse the read too.
        for after in [Some(file.clone()), None] {
            let mut shell = two_others();
            let effect = confirmed(&mut shell, NodePlace::First);

            moved(
                &mut shell,
                ShellEvent::Port(PortAnswer::NodeRemoved {
                    op: op_of(&effect),
                    answer: Err(why),
                    listed: after,
                }),
            );

            assert_eq!(shell.nodes.dialog, None);
            assert_eq!(shell.nodes.news, NodesNews::NotRemoved(why));
            assert_eq!(shell.nodes.listed, file);
        }
    }
}

#[test]
fn an_answer_of_a_removal_that_nothing_waits_for_changes_nothing() {
    let answer = |op| {
        ShellEvent::Port(PortAnswer::NodeRemoved {
            op,
            answer: Ok(()),
            listed: Some(Vec::new()),
        })
    };
    let mut shell = two_others();
    let first = op_of(&confirmed(&mut shell, NodePlace::First));
    // The page was left and opened again meanwhile.
    moved(&mut shell, user(UserEvent::SettingsClosed));
    assert_eq!(refused(&mut shell, answer(first)), Refusal::Unexpected);
    let file = vec![saved(), other("old.example.org")];
    let mut again = page_over(shell, Ok(Some(saved())), file);
    assert_eq!(refused(&mut again, answer(first)), Refusal::Unexpected);
    let second = op_of(&confirmed(&mut again, NodePlace::First));
    assert_ne!(first, second);
    assert_eq!(refused(&mut again, answer(first)), Refusal::Unexpected);
}

#[test]
fn after_a_switch_the_node_that_was_left_is_a_row_that_can_be_removed() {
    let mut shell = page_over(listed(), Ok(Some(saved())), vec![saved()]);
    assert!(!shell.nodes.can_remove());
    moved(&mut shell, user(UserEvent::NodeChangePressed));
    let reach = super::nodes::submit(&mut shell, "new.example.org:2049");
    let new = reached_node("new.example.org:2049");
    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Ok(new.clone()),
        }),
    );
    let save = moved(&mut shell, user(UserEvent::NodeUsePressed));
    let now = SavedNode::new(
        new.address().clone(),
        new.name_and_port().to_owned(),
        new.id().clone(),
    );

    moved(
        &mut shell,
        ShellEvent::Port(PortAnswer::NodeSaved {
            op: op_of(&save),
            answer: Ok(()),
            listed: Some(vec![now.clone(), saved()]),
        }),
    );

    assert!(matches!(&shell.nodes.entry, NodeEntryState::Saved { node, .. } if *node == now));
    assert_eq!(rows(&shell), [saved().name_and_port()]);
    assert!(shell.nodes.can_remove());
}
