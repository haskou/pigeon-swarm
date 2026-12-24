// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node: the node is typed, reached, shown and used.

use super::{NODE, NUMBER, OTHER_NODE, flow, flow_with, moved, refused, with_node};
use crate::model::account_at::WithoutPress;
use crate::model::first_run::{
    Effect, Event, NodeEvent, NodeFor, NodeForm, NodeFormEvent, NodePhase, NodeSite, NodeStep,
    Protect, Refusal, Session, Stage, Unlock, UnlockState, Welcome,
};
use crate::port::account_at::{AccountAt, Elsewhere};
use crate::port::doubles::{
    PLANTED_NODE_ID, account_number, different_node, node_address, reached_node,
};
use crate::port::first_run::{NodeEntry, NodeRefusal, Tier};

/// Every refusal of a typed node.
fn every_refusal() -> [NodeRefusal; 14] {
    [
        NodeRefusal::Malformed,
        NodeRefusal::NoPeerId,
        NodeRefusal::Name,
        NodeRefusal::Port,
        NodeRefusal::NoAddress,
        NodeRefusal::Refused,
        NodeRefusal::Unreachable,
        NodeRefusal::DifferentNode(different_node(
            PLANTED_NODE_ID,
            "12D3KooWOtherNodeOfATestNotTheNamedOne",
        )),
        NodeRefusal::LookupFailed,
        NodeRefusal::DestinationRefused,
        NodeRefusal::ConnectionRefused,
        NodeRefusal::IdChanged,
        NodeRefusal::ListFull,
        NodeRefusal::NotSaved,
    ]
}

/// The form with `text` in its field, in `phase`.
fn form_in(text: &str, phase: NodePhase) -> NodeForm {
    NodeForm {
        entry: NodeEntry::typed(text.to_owned()),
        phase,
    }
}

/// The node step of a new account with `text` in its field, in `phase`.
fn step(text: &str, phase: NodePhase) -> Stage {
    Stage::Node(NodeStep {
        form: form_in(text, phase),
        purpose: NodeFor::NewAccount,
    })
}

/// The step with the field open and no problem.
fn typing(text: &str) -> Stage {
    step(text, NodePhase::Typing { problem: None })
}

/// The step that waits for the backend to reach `text`.
fn checking(text: &str) -> Stage {
    step(text, NodePhase::Checking)
}

/// The step that shows the node at `text`, reached.
fn reached(text: &str) -> Stage {
    step(text, NodePhase::Reached(reached_node(text)))
}

/// The step that saves the node at `text`.
fn saving(text: &str) -> Stage {
    step(text, NodePhase::Saving(reached_node(text)))
}

/// An event of the form of the node step.
fn form_event(event: NodeFormEvent) -> Event {
    Event::Node(NodeEvent::Form(event))
}

#[test]
fn back_is_the_welcome() {
    let mut flow = flow(typing(""));
    let effect = moved(&mut flow, Event::Node(NodeEvent::BackPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
}

#[test]
fn a_submit_keeps_the_typed_text_and_asks_to_reach_the_node() {
    let mut flow = flow(typing(""));
    let typed = NodeEntry::typed(NODE.to_owned());
    let effect = moved(
        &mut flow,
        form_event(NodeFormEvent::Submitted(typed.clone())),
    );
    assert_eq!(effect, Effect::CheckNode(NodeSite::Step, typed));
    assert_eq!(flow.stage(), &checking(NODE));
}

#[test]
fn a_new_submit_takes_the_problem_of_the_last_one_away() {
    let mut flow = flow(step(
        "no accents é",
        NodePhase::Typing {
            problem: Some(NodeRefusal::Name),
        },
    ));
    let typed = NodeEntry::typed(NODE.to_owned());
    moved(&mut flow, form_event(NodeFormEvent::Submitted(typed)));
    assert_eq!(flow.stage(), &checking(NODE));
}

#[test]
fn a_press_while_the_node_is_being_reached_does_nothing() {
    let mut flow = flow(checking(NODE));
    let again = NodeEntry::typed(OTHER_NODE.to_owned());
    let refusal = refused(&mut flow, form_event(NodeFormEvent::Submitted(again)));
    assert_eq!(refusal, Refusal::Busy);
    let refusal = refused(&mut flow, form_event(NodeFormEvent::UsePressed));
    assert_eq!(refusal, Refusal::Busy);
}

#[test]
fn a_node_that_was_reached_is_shown_and_nothing_is_saved_until_it_is_used() {
    let mut flow = flow(checking(NODE));
    let effect = moved(
        &mut flow,
        form_event(NodeFormEvent::Reached(Ok(reached_node(NODE)))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &reached(NODE));
    assert_eq!(flow.session().node(), None);
}

#[test]
fn using_the_node_that_was_reached_saves_exactly_that_node() {
    let mut flow = flow(reached(NODE));
    let effect = moved(&mut flow, form_event(NodeFormEvent::UsePressed));
    assert_eq!(effect, Effect::SaveNode(NodeSite::Step, reached_node(NODE)));
    assert_eq!(flow.stage(), &saving(NODE));
    assert_eq!(flow.session().node(), None);
}

#[test]
fn a_node_that_was_saved_is_kept_in_the_session_and_asks_what_the_device_offers() {
    let mut flow = flow(saving(NODE));
    let effect = moved(&mut flow, form_event(NodeFormEvent::Saved(Ok(()))));
    assert_eq!(effect, Effect::ReadOffer);
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Reading));
    assert_eq!(flow.session().offered_tier(), None);
    assert_eq!(flow.session().node(), Some(&node_address(NODE)));
}

#[test]
fn a_new_node_replaces_the_one_of_the_session() {
    let mut flow = flow_with(saving(OTHER_NODE), with_node());
    moved(&mut flow, form_event(NodeFormEvent::Saved(Ok(()))));
    assert_eq!(flow.session().node(), Some(&node_address(OTHER_NODE)));
}

#[test]
fn a_node_that_could_not_be_saved_is_not_the_node_of_the_session() {
    let mut flow = flow(saving(NODE));
    let effect = moved(
        &mut flow,
        form_event(NodeFormEvent::Saved(Err(NodeRefusal::NotSaved))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &step(
            NODE,
            NodePhase::Typing {
                problem: Some(NodeRefusal::NotSaved)
            }
        )
    );
    assert_eq!(flow.session().node(), None);
}

#[test]
fn every_refusal_stays_in_the_field_with_its_problem_and_takes_no_node() {
    for refusal in every_refusal() {
        let mut flow = flow(checking("typed text"));
        let effect = moved(
            &mut flow,
            form_event(NodeFormEvent::Reached(Err(refusal.clone()))),
        );
        assert_eq!(effect, Effect::None, "{refusal:?}");
        assert_eq!(
            flow.stage(),
            &step(
                "typed text",
                NodePhase::Typing {
                    problem: Some(refusal.clone())
                }
            ),
            "{refusal:?}"
        );
        assert_eq!(flow.session().node(), None, "{refusal:?}");
    }
}

#[test]
fn a_node_is_used_only_after_it_was_reached() {
    let mut open = flow(typing(NODE));
    assert_eq!(
        refused(&mut open, form_event(NodeFormEvent::UsePressed)),
        Refusal::Unexpected
    );
    let mut saving = flow(saving(NODE));
    assert_eq!(
        refused(&mut saving, form_event(NodeFormEvent::UsePressed)),
        Refusal::Busy
    );
}

#[test]
fn an_answer_nobody_waits_for_is_refused() {
    let mut flow = flow(typing(NODE));
    let refusal = refused(
        &mut flow,
        form_event(NodeFormEvent::Reached(Ok(reached_node(NODE)))),
    );
    assert_eq!(refusal, Refusal::Unexpected);
    let refusal = refused(&mut flow, form_event(NodeFormEvent::Saved(Ok(()))));
    assert_eq!(refusal, Refusal::Unexpected);
}

/// The node step of the account the unlock opened, with `text` in its field.
fn opened_step(text: &str, phase: NodePhase) -> Stage {
    Stage::Node(NodeStep {
        form: form_in(text, phase),
        purpose: NodeFor::OpenedAccount { unreadable: false },
    })
}

/// The session right after an unlock opened an account of level `tier`.
fn opened_session(tier: Tier) -> Session {
    Session::new()
        .tier_set(tier)
        .account_number_set(account_number(NUMBER))
}

#[test]
fn for_an_opened_account_a_submit_asks_to_reach_the_node() {
    let mut flow = flow_with(
        opened_step("", NodePhase::Typing { problem: None }),
        opened_session(Tier::PasswordOnly),
    );
    let typed = NodeEntry::typed(NODE.to_owned());
    let effect = moved(
        &mut flow,
        form_event(NodeFormEvent::Submitted(typed.clone())),
    );
    assert_eq!(effect, Effect::CheckNode(NodeSite::Step, typed));
    assert_eq!(flow.stage(), &opened_step(NODE, NodePhase::Checking));
}

#[test]
fn for_an_opened_account_a_refused_node_stays_in_the_field_with_its_problem() {
    let mut flow = flow_with(
        opened_step("a node", NodePhase::Checking),
        opened_session(Tier::PasswordOnly),
    );
    let effect = moved(
        &mut flow,
        form_event(NodeFormEvent::Reached(Err(NodeRefusal::Unreachable))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &opened_step(
            "a node",
            NodePhase::Typing {
                problem: Some(NodeRefusal::Unreachable)
            }
        )
    );
    assert_eq!(flow.session().node(), None);
}

/// The opened account whose node was chosen and is asked for it.
fn opened_asking() -> crate::model::first_run::FirstRun {
    let mut flow = flow_with(
        opened_step(NODE, NodePhase::Reached(reached_node(NODE))),
        opened_session(Tier::PasswordOnly),
    );
    let effect = moved(&mut flow, form_event(NodeFormEvent::UsePressed));
    assert_eq!(effect, Effect::AskAccount(reached_node(NODE)));
    assert_eq!(
        flow.stage(),
        &opened_step(NODE, NodePhase::Asking(reached_node(NODE)))
    );
    flow
}

/// The answer whether the node has the account.
const fn asked(answer: AccountAt) -> Event {
    Event::Node(NodeEvent::AccountAsked(answer))
}

#[test]
fn for_an_opened_account_the_node_is_asked_for_it_and_only_then_saved() {
    let mut flow = opened_asking();
    let effect = moved(&mut flow, asked(AccountAt::Held));
    assert_eq!(effect, Effect::SaveNode(NodeSite::Step, reached_node(NODE)));
}

#[test]
fn for_an_opened_account_a_node_without_it_is_refused_or_asked_about() {
    for (answer, why) in [
        (
            AccountAt::NotHeld(Elsewhere::Serves),
            NodeRefusal::AccountElsewhere,
        ),
        (AccountAt::NotChecked, NodeRefusal::AccountNotChecked),
    ] {
        let mut flow = opened_asking();
        assert_eq!(moved(&mut flow, asked(answer)), Effect::None);
        let problem = Some(why);
        assert_eq!(
            flow.stage(),
            &opened_step(NODE, NodePhase::Typing { problem })
        );
        assert_eq!(flow.session().node(), None);
    }
    let press = |press| Event::Node(NodeEvent::Without(press));
    let mut flow = opened_asking();
    let answer = AccountAt::NotHeld(Elsewhere::NoneKnown);
    assert_eq!(moved(&mut flow, asked(answer)), Effect::None);
    // The question is answered first, and without the tick nothing is saved.
    refused(&mut flow, Event::Node(NodeEvent::BackPressed));
    refused(&mut flow, press(WithoutPress::Used { ticked: false }));
    let effect = moved(&mut flow, press(WithoutPress::Used { ticked: true }));
    assert_eq!(effect, Effect::SaveNode(NodeSite::Step, reached_node(NODE)));
}

#[test]
fn for_an_opened_account_back_during_the_ask_closes_it_and_the_late_answer_is_dropped() {
    let mut flow = opened_asking();
    let effect = moved(&mut flow, Event::Node(NodeEvent::BackPressed));
    assert_eq!(effect, Effect::CloseUnlocked);
    for answer in [AccountAt::Held, AccountAt::NotHeld(Elsewhere::NoneKnown)] {
        assert_eq!(refused(&mut flow, asked(answer)), Refusal::WrongStage);
    }
}

#[test]
fn a_node_for_every_other_account_is_saved_without_the_ask() {
    let number = account_number(NUMBER);
    let save = Effect::SaveNode(NodeSite::Step, reached_node(NODE));
    // A new restore looks at the folder once more, and asks no node either.
    let look = Effect::SaveNodeOfARestore(reached_node(NODE));
    for (purpose, saves) in [
        (NodeFor::NewAccount, &save),
        (NodeFor::Restore, &look),
        (NodeFor::RestoreElsewhere { number }, &save),
        (NodeFor::StoppedRestore, &save),
    ] {
        let shown = format!("{purpose:?}");
        let mut flow = flow(Stage::Node(NodeStep {
            form: form_in(NODE, NodePhase::Reached(reached_node(NODE))),
            purpose,
        }));
        let effect = moved(&mut flow, form_event(NodeFormEvent::UsePressed));
        assert_eq!(&effect, saves, "{shown}");
    }
}

#[test]
fn for_an_opened_account_a_saved_node_is_handed_over_and_never_asks_a_new_password() {
    for tier in [Tier::PasswordOnly, Tier::SystemLogin, Tier::Unrecognised] {
        let mut flow = flow_with(
            opened_step(NODE, NodePhase::Saving(reached_node(NODE))),
            opened_session(tier),
        );
        let effect = moved(&mut flow, form_event(NodeFormEvent::Saved(Ok(()))));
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
        let mut flow = flow_with(
            opened_step(NODE, NodePhase::Typing { problem: None }),
            opened_session(tier),
        );
        let effect = moved(&mut flow, Event::Node(NodeEvent::BackPressed));
        assert_eq!(effect, Effect::CloseUnlocked);
        assert_eq!(flow.stage(), &Stage::Unlock(Unlock::fresh(Some(tier))));
        // Nothing of the closed account is kept: no number, no node.
        assert_eq!(flow.session(), &Session::new());
    }
}

#[test]
fn back_while_a_node_is_checked_leaves_and_the_late_answer_changes_nothing() {
    let session = opened_session(Tier::PasswordOnly);
    let opened = opened_step(NODE, NodePhase::Checking);
    let form = Stage::Unlock(
        Unlock::fresh(Some(Tier::PasswordOnly)).at(UnlockState::Form { problem: None }),
    );
    let welcome = Stage::Welcome(Welcome::Idle);
    for (mut flow, effect, stage) in [
        (flow_with(opened, session), Effect::CloseUnlocked, form),
        (flow(checking(NODE)), Effect::None, welcome),
    ] {
        assert_eq!(
            moved(&mut flow, Event::Node(NodeEvent::BackPressed)),
            effect
        );
        assert_eq!(flow.stage(), &stage);
        // The backend ends the check with this answer. No screen waits for it.
        let late = form_event(NodeFormEvent::Reached(Err(NodeRefusal::Unreachable)));
        refused(&mut flow, late);
        assert_eq!(flow.stage(), &stage);
    }
}
