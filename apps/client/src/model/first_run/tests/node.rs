// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node.

use super::{NODE, OTHER_NODE, flow, flow_with, form, moved, with_node};
use crate::model::first_run::{Effect, Event, NodeEvent, NodeStep, Protect, Stage, Welcome};
use crate::port::doubles::node_address;
use crate::port::first_run::{NodeEntry, NodeRefusal};

/// The node step with `text` in its field.
fn step(text: &str, problem: Option<NodeRefusal>) -> Stage {
    Stage::Node(NodeStep {
        entry: NodeEntry::typed(text.to_owned()),
        problem,
    })
}

#[test]
fn back_is_the_welcome() {
    let mut flow = flow(step("", None));
    let effect = moved(&mut flow, Event::Node(NodeEvent::BackPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
}

#[test]
fn a_submit_keeps_the_typed_text_and_asks_for_its_check() {
    let mut flow = flow(step("", None));
    let typed = NodeEntry::typed(NODE.to_owned());
    let effect = moved(&mut flow, Event::Node(NodeEvent::Submitted(typed.clone())));
    assert_eq!(effect, Effect::CheckNode(typed));
    assert_eq!(flow.stage(), &step(NODE, None));
}

#[test]
fn a_new_submit_takes_the_problem_of_the_last_one_away() {
    let mut flow = flow(step("not an address", Some(NodeRefusal::Malformed)));
    let typed = NodeEntry::typed(NODE.to_owned());
    moved(&mut flow, Event::Node(NodeEvent::Submitted(typed)));
    assert_eq!(flow.stage(), &step(NODE, None));
}

#[test]
fn an_accepted_address_is_kept_in_the_session_and_leads_to_the_password() {
    let mut flow = flow(step(NODE, None));
    let effect = moved(
        &mut flow,
        Event::Node(NodeEvent::Checked(Ok(node_address(NODE)))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Editing(form(None))));
    assert_eq!(flow.session().node(), Some(&node_address(NODE)));
}

#[test]
fn a_new_accepted_address_replaces_the_one_of_the_session() {
    let mut flow = flow_with(step(OTHER_NODE, None), with_node());
    moved(
        &mut flow,
        Event::Node(NodeEvent::Checked(Ok(node_address(OTHER_NODE)))),
    );
    assert_eq!(flow.session().node(), Some(&node_address(OTHER_NODE)));
}

#[test]
fn a_refused_address_stays_in_the_field_with_its_problem() {
    let mut flow = flow(step("not an address", None));
    let effect = moved(
        &mut flow,
        Event::Node(NodeEvent::Checked(Err(NodeRefusal::Malformed))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &step("not an address", Some(NodeRefusal::Malformed))
    );
    assert_eq!(flow.session().node(), None);
}
