// SPDX-License-Identifier: AGPL-3.0-only
//! The Copy button of a node that was reached: what is copied, and when an
//! answer is still said.

use super::{NODE, OTHER_NODE, flow, moved, refused};
use crate::model::first_run::{
    Effect, Event, Finishing, FirstRun, NodeCopyEvent, NodeEvent, NodeFor, NodeForm, NodeFormEvent,
    NodePhase, NodeStep, Refusal, Stage, WelcomeEvent,
};
use crate::model::node_copy::NodeBox;
use crate::model::shell::Op;
use crate::port::doubles::{PLANTED_NODE_ID, node_address, reached_node};
use crate::port::first_run::{
    IdOrigin, NodeEntry, NodeId, ProfileStart, PublishFault, ReachedNode,
};
use crate::port::public_copy::NotCopied;
use crate::text::copied::CopyAnswer;

fn id() -> NodeId {
    NodeId::new(PLANTED_NODE_ID.to_owned())
}

fn form(node: ReachedNode) -> NodeForm {
    NodeForm {
        entry: NodeEntry::typed(NODE.to_owned()),
        phase: NodePhase::Reached(node),
    }
}

/// The node step with `node` reached.
fn step(node: ReachedNode) -> FirstRun {
    flow(Stage::Node(NodeStep {
        form: form(node),
        purpose: NodeFor::NewAccount,
    }))
}

/// The two screens of the first run that show a whole ID.
fn both() -> [FirstRun; 2] {
    [
        step(reached_node(NODE)),
        flow(Stage::Finishing(Finishing::NodeFault {
            fault: PublishFault::Unreachable,
            form: form(reached_node(NODE)),
        })),
    ]
}

/// Presses Copy: the number of the press.
#[track_caller]
fn press(flow: &mut FirstRun) -> Op {
    let effect = moved(flow, Event::NodeCopy(NodeCopyEvent::Pressed));
    let Effect::CopyNodeId { op, id: copied } = effect else {
        panic!("nothing is copied: {effect:?}");
    };
    assert_eq!(copied, id());
    op
}

fn answer(op: Op, answer: Result<(), NotCopied>) -> Event {
    Event::NodeCopy(NodeCopyEvent::Answered { op, answer })
}

/// The line under the ID on screen.
fn line(flow: &FirstRun) -> CopyAnswer {
    flow.node_copy().map_or(CopyAnswer::Nothing, |copy| {
        copy.line(NodeBox::Reached, &id())
    })
}

#[test]
fn a_press_copies_the_shown_id_and_moves_nothing_else() {
    for mut flow in both() {
        let before = flow.clone();
        let op = press(&mut flow);
        assert_eq!(line(&flow), CopyAnswer::Nothing);
        assert_eq!(flow.stage(), before.stage());
        assert_eq!(flow.session(), before.session());
        assert_eq!(moved(&mut flow, answer(op, Ok(()))), Effect::None);
        assert_eq!(line(&flow), CopyAnswer::Copied);
        assert_eq!(flow.stage(), before.stage());
    }
}

#[test]
fn a_press_takes_the_old_line_away_and_the_older_answer_is_dropped() {
    for mut flow in both() {
        let first = press(&mut flow);
        moved(&mut flow, answer(first, Err(NotCopied)));
        assert_eq!(line(&flow), CopyAnswer::NotCopied);
        let second = press(&mut flow);
        assert_ne!(first, second);
        assert_eq!(line(&flow), CopyAnswer::Nothing);
        assert_eq!(
            refused(&mut flow, answer(first, Ok(()))),
            Refusal::Unexpected
        );
        assert_eq!(line(&flow), CopyAnswer::Nothing);
        moved(&mut flow, answer(second, Ok(())));
        assert_eq!(line(&flow), CopyAnswer::Copied);
    }
}

#[test]
fn an_answer_after_the_page_was_left_says_nothing_on_the_same_id() {
    let mut flow = step(reached_node(NODE));
    let first = press(&mut flow);
    moved(&mut flow, Event::Node(NodeEvent::BackPressed));
    assert_eq!(flow.node_copy(), None);
    // The same node, reached once more on the same step.
    let node = |event| Event::Node(NodeEvent::Form(event));
    moved(&mut flow, Event::Welcome(WelcomeEvent::CreatePressed));
    moved(
        &mut flow,
        Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh)),
    );
    moved(
        &mut flow,
        node(NodeFormEvent::Submitted(NodeEntry::typed(
            OTHER_NODE.to_owned(),
        ))),
    );
    moved(
        &mut flow,
        node(NodeFormEvent::Reached(Ok(reached_node(NODE)))),
    );
    assert_eq!(
        refused(&mut flow, answer(first, Ok(()))),
        Refusal::Unexpected
    );
    assert_eq!(line(&flow), CopyAnswer::Nothing);
    // The numbers go on: a press after it is another one.
    assert_ne!(press(&mut flow), first);
}

#[test]
fn the_press_of_another_control_takes_the_line_away() {
    let mut flow = step(reached_node(NODE));
    let op = press(&mut flow);
    moved(&mut flow, answer(op, Ok(())));
    moved(
        &mut flow,
        Event::Node(NodeEvent::Form(NodeFormEvent::UsePressed)),
    );
    assert_eq!(line(&flow), CopyAnswer::Nothing);
}

#[test]
fn an_id_that_is_not_shown_whole_is_not_copied() {
    for origin in [IdOrigin::Typed, IdOrigin::Saved] {
        let node = ReachedNode::new(node_address(NODE), NODE.to_owned(), id(), origin, false);
        assert_eq!(
            refused(&mut step(node), Event::NodeCopy(NodeCopyEvent::Pressed)),
            Refusal::Unexpected
        );
    }
}
