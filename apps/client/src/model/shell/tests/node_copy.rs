// SPDX-License-Identifier: AGPL-3.0-only
//! The Copy buttons of the Nodes page and of its question: what each copies,
//! and when an answer is still said.

use super::nodes::{another_node, op_of, probed, question, submit, used};
use super::{moved, port, refused, user};
use crate::model::node_copy::NodeBox;
use crate::model::shell::{Op, Page, PortAnswer, Refusal, Shell, ShellEffect, UserEvent};
use crate::port::doubles::{PLANTED_NODE_ID, reached_node};
use crate::port::first_run::{NodeId, NodeRefusal};
use crate::port::public_copy::NotCopied;
use crate::text::copied::CopyAnswer;

/// The list, with the saved ID and the one that answered.
fn two_ids() -> Shell {
    probed(Err(NodeRefusal::DifferentNode(another_node())))
}

/// The form, with a node reached whose ID is shown whole.
fn reached() -> Shell {
    let mut shell = probed(Err(NodeRefusal::Unreachable));
    moved(&mut shell, user(UserEvent::NodeChangePressed));
    let reach = submit(&mut shell, "node.example.org:2049");
    moved(
        &mut shell,
        port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Ok(reached_node("node.example.org:2049")),
        }),
    );
    shell
}

/// Presses Copy under `place`: the number of the press and what it copies.
#[track_caller]
fn press(shell: &mut Shell, place: NodeBox) -> (Op, NodeId) {
    let effect = moved(shell, user(UserEvent::NodeCopyPressed(place)));
    let ShellEffect::CopyNodeId { op, id } = effect else {
        panic!("nothing is copied: {effect:?}");
    };
    (op, id)
}

/// The line under the box `place` that shows `id`.
fn line(shell: &Shell, place: NodeBox, id: &NodeId) -> CopyAnswer {
    let copy = shell.node_copy.as_ref();
    copy.map_or(CopyAnswer::Nothing, |copy| copy.line(place, id))
}

/// Each box with a page that shows it and the ID it shows.
fn boxes() -> Vec<(NodeBox, Shell, NodeId)> {
    let planted = || NodeId::new(PLANTED_NODE_ID.to_owned());
    let other = || another_node().answered().clone();
    vec![
        (NodeBox::Reached, reached(), planted()),
        (NodeBox::Saved, two_ids(), planted()),
        (NodeBox::Answered, two_ids(), other()),
        (NodeBox::QuestionSaved, question().0, planted()),
        (NodeBox::QuestionNew, question().0, other()),
    ]
}

#[test]
fn each_box_copies_the_id_it_shows_and_nothing_else_of_the_page_moves() {
    for (place, mut shell, shown) in boxes() {
        let before = shell.clone();
        let (op, copied) = press(&mut shell, place);
        assert_eq!(copied, shown, "{place:?}");
        assert_eq!(shell.nodes, before.nodes, "{place:?}");
        assert_eq!(
            line(&shell, place, &shown),
            CopyAnswer::Nothing,
            "{place:?}"
        );
        moved(
            &mut shell,
            port(PortAnswer::NodeIdCopied { op, answer: Ok(()) }),
        );
        assert_eq!(shell.nodes, before.nodes, "{place:?}");
        for other in NodeBox::ALL {
            let expected = if other == place {
                CopyAnswer::Copied
            } else {
                CopyAnswer::Nothing
            };
            assert_eq!(line(&shell, other, &shown), expected, "{place:?} {other:?}");
        }
    }
}

#[test]
fn a_box_that_is_not_on_screen_copies_nothing() {
    for (shown, shell, _) in boxes() {
        for place in NodeBox::ALL {
            let together = match shown {
                NodeBox::Reached => place == NodeBox::Reached,
                NodeBox::Saved | NodeBox::Answered => {
                    matches!(place, NodeBox::Saved | NodeBox::Answered)
                }
                NodeBox::QuestionSaved | NodeBox::QuestionNew => {
                    matches!(place, NodeBox::QuestionSaved | NodeBox::QuestionNew)
                }
            };
            if !together {
                let mut shell = shell.clone();
                assert_eq!(
                    refused(&mut shell, user(UserEvent::NodeCopyPressed(place))),
                    Refusal::Unexpected,
                    "{shown:?} {place:?}"
                );
            }
        }
    }
}

#[test]
fn only_the_answer_of_the_last_press_is_said() {
    let mut shell = two_ids();
    let (first, saved) = press(&mut shell, NodeBox::Saved);
    let (second, other) = press(&mut shell, NodeBox::Answered);
    assert_eq!(
        refused(
            &mut shell,
            port(PortAnswer::NodeIdCopied {
                op: first,
                answer: Ok(())
            })
        ),
        Refusal::Unexpected
    );
    assert_eq!(line(&shell, NodeBox::Saved, &saved), CopyAnswer::Nothing);
    moved(
        &mut shell,
        port(PortAnswer::NodeIdCopied {
            op: second,
            answer: Err(NotCopied),
        }),
    );
    assert_eq!(
        line(&shell, NodeBox::Answered, &other),
        CopyAnswer::NotCopied
    );
    // The next press takes it away before its own answer.
    press(&mut shell, NodeBox::Answered);
    assert_eq!(line(&shell, NodeBox::Answered, &other), CopyAnswer::Nothing);
}

#[test]
fn an_answer_after_the_question_was_closed_says_nothing_when_it_opens_again() {
    let (mut shell, _) = question();
    let (op, _) = press(&mut shell, NodeBox::QuestionNew);
    moved(&mut shell, user(UserEvent::NodeKeepPressed));
    assert_eq!(shell.node_copy, None);
    moved(&mut shell, user(UserEvent::NodeNewPressed));
    assert_eq!(
        refused(
            &mut shell,
            port(PortAnswer::NodeIdCopied { op, answer: Ok(()) })
        ),
        Refusal::Unexpected
    );
    assert_eq!(shell.node_copy, None);
}

#[test]
fn an_answer_after_the_page_was_left_says_nothing() {
    let mut shell = two_ids();
    let (op, _) = press(&mut shell, NodeBox::Saved);
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Privacy)),
    );
    assert_eq!(shell.node_copy, None);
    assert_eq!(
        refused(
            &mut shell,
            port(PortAnswer::NodeIdCopied { op, answer: Ok(()) })
        ),
        Refusal::Unexpected
    );
}

#[test]
fn an_answer_of_a_port_that_takes_the_box_away_drops_the_press() {
    let mut shell = reached();
    let save = used(&mut shell, UserEvent::NodeUsePressed);
    let (op, _) = press(&mut shell, NodeBox::Reached);
    assert!(shell.node_copy.is_some());
    // No press of the person comes between: the save ends and closes the form.
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op: op_of(&save),
            answer: Ok(()),
            listed: None,
        }),
    );
    assert_eq!(shell.node_copy, None);
    assert_eq!(
        refused(
            &mut shell,
            port(PortAnswer::NodeIdCopied { op, answer: Ok(()) })
        ),
        Refusal::Unexpected
    );
}
