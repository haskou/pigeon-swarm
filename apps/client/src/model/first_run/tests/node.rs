// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node.

use super::{NODE, NUMBER, OTHER_NODE, flow, flow_with, moved, with_node};
use crate::model::first_run::{
    Effect, Event, NodeEvent, NodeFor, NodeStep, Protect, Session, Stage, Unlock, UnlockState,
    Welcome,
};
use crate::port::doubles::{account_number, node_address};
use crate::port::first_run::{NodeEntry, NodeRefusal, Tier};

/// The node step with `text` in its field.
fn step(text: &str, problem: Option<NodeRefusal>) -> Stage {
    Stage::Node(NodeStep {
        entry: NodeEntry::typed(text.to_owned()),
        problem,
        purpose: NodeFor::NewAccount,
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
fn an_accepted_address_is_kept_in_the_session_and_asks_what_the_device_offers() {
    let mut flow = flow(step(NODE, None));
    let effect = moved(
        &mut flow,
        Event::Node(NodeEvent::Checked(Ok(node_address(NODE)))),
    );
    assert_eq!(effect, Effect::ReadOffer);
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Reading));
    assert_eq!(flow.session().offered_tier(), None);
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

/// The node step of the account the unlock opened, with `text` in its field.
fn opened_step(text: &str, problem: Option<NodeRefusal>) -> Stage {
    Stage::Node(NodeStep {
        entry: NodeEntry::typed(text.to_owned()),
        problem,
        purpose: NodeFor::OpenedAccount,
    })
}

/// The session right after an unlock opened an account of level `tier`.
fn opened_session(tier: Tier) -> Session {
    Session::new()
        .tier_set(tier)
        .account_number_set(account_number(NUMBER))
}

#[test]
fn for_an_opened_account_a_submit_asks_for_the_same_check() {
    let mut flow = flow_with(opened_step("", None), opened_session(Tier::PasswordOnly));
    let typed = NodeEntry::typed(NODE.to_owned());
    let effect = moved(&mut flow, Event::Node(NodeEvent::Submitted(typed.clone())));
    assert_eq!(effect, Effect::CheckNode(typed));
    assert_eq!(flow.stage(), &opened_step(NODE, None));
}

#[test]
fn for_an_opened_account_a_refused_address_stays_in_the_field_with_its_problem() {
    let mut flow = flow_with(
        opened_step("not an address", None),
        opened_session(Tier::PasswordOnly),
    );
    let effect = moved(
        &mut flow,
        Event::Node(NodeEvent::Checked(Err(NodeRefusal::Malformed))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &opened_step("not an address", Some(NodeRefusal::Malformed))
    );
    assert_eq!(flow.session().node(), None);
}

#[test]
fn for_an_opened_account_an_accepted_address_hands_it_over_and_never_asks_a_new_password() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin, Tier::Unrecognised] {
        let mut flow = flow_with(opened_step(NODE, None), opened_session(tier));
        let effect = moved(
            &mut flow,
            Event::Node(NodeEvent::Checked(Ok(node_address(NODE)))),
        );
        assert_eq!(effect, Effect::OpenUnlocked(node_address(NODE)));
        assert_eq!(
            flow.stage(),
            &Stage::Unlock(Unlock {
                tier: Some(tier),
                state: UnlockState::Opening,
                revealed: false,
            })
        );
        assert_eq!(flow.session().node(), Some(&node_address(NODE)));
        assert_eq!(
            flow.session().account_number(),
            Some(&account_number(NUMBER))
        );
    }
}

#[test]
fn for_an_opened_account_back_closes_it_and_asks_for_the_password_again() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin] {
        let mut flow = flow_with(opened_step(NODE, None), opened_session(tier));
        let effect = moved(&mut flow, Event::Node(NodeEvent::BackPressed));
        assert_eq!(effect, Effect::CloseUnlocked);
        assert_eq!(flow.stage(), &Stage::Unlock(Unlock::fresh(Some(tier))));
        // Nothing of the closed account is kept: no number, no node.
        assert_eq!(flow.session(), &Session::new());
    }
}
