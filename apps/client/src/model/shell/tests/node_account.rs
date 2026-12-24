// SPDX-License-Identifier: AGPL-3.0-only
//! A node that does not have the account: the ask before a node is saved, from
//! the form and from the question about a new ID, and the notice that the own
//! node says so.

use super::conversation::listed;
use super::link::started;
use super::nodes::{
    NAME, STORED, ask, nodes_page_over, op_of, probed_over, question, saved, submit, use_typed,
};
use super::{moved, port, refused, user};
use crate::model::account_at::{Without, WithoutPress};
use crate::model::first_run::NodePhase;
use crate::model::shell::{
    NewStep, NodeEntryState, NodeQuestion, NodesNews, Op, Page, PortAnswer, Refusal, Shell,
    ShellEffect, ShellEvent, UserEvent,
};
use crate::port::account_at::{AccountAt, Elsewhere, OwnNodeSays};
use crate::port::chat::{ChatEvent, LinkState, StartFault};
use crate::port::doubles::{node_address, reached_node};
use crate::port::first_run::NodeRefusal;

/// The name and port of the node the person wants to use.
const NEW: &str = "other.example.org:2049";

/// The three reasons to ask the person, and the answer each follows.
const ASKED: [(Elsewhere, Without); 3] = [
    (Elsewhere::NotServing, Without::NotWorking),
    (Elsewhere::NoneKnown, Without::NoneKnown),
    (Elsewhere::NeitherHas, Without::NeitherHas),
];

/// The answer `answer` of the ask `op`.
fn asked(op: Op, answer: AccountAt) -> ShellEvent {
    port(PortAnswer::AccountAsked { op, answer })
}

/// The Nodes page with the node at [`NEW`] reached in the form, and it is asked
/// for the account.
fn asking() -> (Shell, Op) {
    let (mut shell, _) = nodes_page_over(listed(), Some(saved()));
    moved(&mut shell, user(UserEvent::NodeChangePressed));
    let reach = submit(&mut shell, NEW);
    // The check of the node asks nothing about the account.
    assert!(matches!(reach, ShellEffect::ReachNode { .. }), "{reach:?}");
    let effect = moved(
        &mut shell,
        port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Ok(reached_node(NEW)),
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    let effect = ask(&mut shell, UserEvent::NodeUsePressed);
    let ShellEffect::AskAccount { op, node } = effect else {
        panic!("{effect:?}");
    };
    assert_eq!(node, reached_node(NEW));
    (shell, op)
}

/// The phase of the form of `shell`.
fn phase(shell: &Shell) -> Option<&NodePhase> {
    shell.nodes.change.as_ref().map(|form| &form.phase)
}

/// The step of the question about the new ID.
fn step(shell: &Shell) -> Option<NewStep> {
    match shell.nodes.dialog.as_deref() {
        Some(NodeQuestion::UseNew(open)) => Some(open.step),
        Some(NodeQuestion::Remove(_)) | None => None,
    }
}

/// The entry node of the page is as it was and nothing was saved.
#[track_caller]
fn unchanged(shell: &Shell) {
    assert_eq!(shell.nodes.news, NodesNews::None);
    assert!(matches!(
        &shell.nodes.entry,
        NodeEntryState::Saved { node, .. } if *node == saved()
    ));
}

#[test]
fn a_node_that_has_the_account_is_saved_as_before() {
    let (mut shell, op) = asking();
    let save = moved(&mut shell, asked(op, AccountAt::Held));
    assert!(matches!(save, ShellEffect::SaveNode { node, .. } if node == reached_node(NEW)));
    assert!(matches!(phase(&shell), Some(NodePhase::Saving(_))));
}

#[test]
fn a_node_without_the_account_is_not_saved_while_another_serves_or_nothing_is_known() {
    for (answer, why) in [
        (
            AccountAt::NotHeld(Elsewhere::Serves),
            NodeRefusal::AccountElsewhere,
        ),
        (AccountAt::NotChecked, NodeRefusal::AccountNotChecked),
    ] {
        let (mut shell, op) = asking();
        assert_eq!(moved(&mut shell, asked(op, answer)), ShellEffect::None);
        let problem = Some(why);
        assert_eq!(phase(&shell), Some(&NodePhase::Typing { problem }));
        let form = shell.nodes.change.as_ref().expect("the form stays");
        assert_eq!(form.entry.text(), NEW);
        unchanged(&shell);
    }
}

#[test]
fn the_person_decides_when_no_node_that_has_the_account_serves() {
    for (elsewhere, why) in ASKED {
        let (mut shell, op) = asking();
        let effect = moved(&mut shell, asked(op, AccountAt::NotHeld(elsewhere)));
        assert_eq!(effect, ShellEffect::None);
        assert_eq!(shell.nodes.without(), Some((&reached_node(NEW), why)));
        assert!(shell.dialog_open());
        unchanged(&shell);
        // Without the tick nothing is saved, whatever the page sends.
        let bare = WithoutPress::Used { ticked: false };
        let refusal = refused(&mut shell, user(UserEvent::NodeWithout(bare)));
        assert_eq!(refusal, Refusal::Unexpected);
        // Nor by the ways of the form under the question.
        for event in [UserEvent::NodeUsePressed, UserEvent::NodeLeft] {
            refused(&mut shell, user(event));
        }

        let mut kept = shell.clone();
        let stop = user(UserEvent::NodeWithout(WithoutPress::Stopped));
        assert_eq!(moved(&mut kept, stop), ShellEffect::None);
        assert!(matches!(phase(&kept), Some(NodePhase::Reached(_))));
        assert!(!kept.dialog_open());
        unchanged(&kept);

        let ticked = WithoutPress::Used { ticked: true };
        let save = moved(&mut shell, user(UserEvent::NodeWithout(ticked)));
        assert!(matches!(save, ShellEffect::SaveNode { node, .. } if node == reached_node(NEW)));
    }
}

#[test]
fn the_form_can_be_left_during_the_ask_and_the_answer_after_that_is_dropped() {
    let (mut shell, op) = asking();
    moved(&mut shell, user(UserEvent::NodeLeft));
    assert_eq!(shell.nodes.change, None);
    for answer in [AccountAt::Held, AccountAt::NotHeld(Elsewhere::NoneKnown)] {
        assert_eq!(refused(&mut shell, asked(op, answer)), Refusal::Unexpected);
    }
    unchanged(&shell);
}

#[test]
fn an_answer_of_an_earlier_ask_does_not_land_on_the_next_one() {
    let (mut shell, first) = asking();
    moved(&mut shell, user(UserEvent::NodeLeft));
    moved(&mut shell, user(UserEvent::NodeChangePressed));
    let reach = submit(&mut shell, "third.example.org:2049");
    moved(
        &mut shell,
        port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Ok(reached_node("third.example.org:2049")),
        }),
    );
    let second = op_of(&ask(&mut shell, UserEvent::NodeUsePressed));
    assert_ne!(first, second);
    assert_eq!(
        refused(&mut shell, asked(first, AccountAt::Held)),
        Refusal::Unexpected
    );
}

#[test]
fn the_question_about_a_new_id_asks_the_node_too_and_can_be_left_meanwhile() {
    let (mut shell, different) = question();
    let ask = ask(&mut shell, UserEvent::NodeNewConfirmed { ticked: true });
    let ShellEffect::AskAccount { op, node } = ask else {
        panic!("{ask:?}");
    };
    assert_eq!(&node, different.answered_node());
    assert_eq!(step(&shell), Some(NewStep::Asking(op)));

    let mut left = shell.clone();
    moved(&mut left, user(UserEvent::NodeKeepPressed));
    assert_eq!(left.nodes.dialog, None);
    refused(&mut left, asked(op, AccountAt::Held));
    unchanged(&left);

    let save = moved(&mut shell, asked(op, AccountAt::Held));
    assert!(matches!(save, ShellEffect::SaveNode { .. }), "{save:?}");
}

#[test]
fn the_question_about_a_new_id_shows_a_refusal_and_gives_way_to_the_other_question() {
    let open = || {
        let (mut shell, _) = question();
        let ask = ask(&mut shell, UserEvent::NodeNewConfirmed { ticked: true });
        (shell, op_of(&ask))
    };
    for (answer, why) in [
        (
            AccountAt::NotHeld(Elsewhere::Serves),
            NodeRefusal::AccountElsewhere,
        ),
        (AccountAt::NotChecked, NodeRefusal::AccountNotChecked),
    ] {
        let (mut shell, op) = open();
        moved(&mut shell, asked(op, answer));
        let Some(NodeQuestion::UseNew(dialog)) = shell.nodes.dialog.as_deref() else {
            panic!("the question stays: {:?}", shell.nodes.dialog);
        };
        assert_eq!((dialog.step, &dialog.problem), (NewStep::Open, &Some(why)));
        unchanged(&shell);
    }
    for (elsewhere, why) in ASKED {
        let (mut shell, op) = open();
        moved(&mut shell, asked(op, AccountAt::NotHeld(elsewhere)));
        assert_eq!(step(&shell), Some(NewStep::Without(why)));
        assert_eq!(shell.nodes.without().map(|(_, why)| why), Some(why));
        unchanged(&shell);

        let mut kept = shell.clone();
        moved(
            &mut kept,
            user(UserEvent::NodeWithout(WithoutPress::Stopped)),
        );
        assert_eq!(kept.nodes.dialog, None);
        unchanged(&kept);

        let bare = WithoutPress::Used { ticked: false };
        refused(&mut shell, user(UserEvent::NodeWithout(bare)));
        let ticked = WithoutPress::Used { ticked: true };
        let save = moved(&mut shell, user(UserEvent::NodeWithout(ticked)));
        assert!(matches!(save, ShellEffect::SaveNode { .. }), "{save:?}");
    }
}

/// The report that the node stored as `address` says `says`.
fn report(address: &str, says: OwnNodeSays) -> ShellEvent {
    ShellEvent::Runtime(ChatEvent::AccountAtOwnNode {
        node: node_address(address),
        says,
    })
}

/// `shell` after its node said that it does not have the account.
fn lacking(mut shell: Shell) -> Shell {
    moved(&mut shell, report(STORED, OwnNodeSays::NotHeld));
    shell
}

#[test]
fn the_notice_comes_with_the_word_of_the_node_and_goes_when_it_has_the_account() {
    assert!(!listed().node_lacks_account());
    let mut shell = lacking(listed());
    assert!(shell.node_lacks_account());
    moved(&mut shell, report(STORED, OwnNodeSays::Held));
    assert!(!shell.node_lacks_account());
}

#[test]
fn the_notice_shows_also_when_the_open_failed_but_not_beside_a_closed_node() {
    for fault in [StartFault::Refused, StartFault::Unclassified] {
        let mut shell = Shell::new();
        moved(&mut shell, started(Err(fault)));
        assert!(lacking(shell).node_lacks_account(), "{fault:?}");
    }
    let mut closed = Shell::new();
    moved(&mut closed, started(Err(StartFault::RegistrationClosed)));
    assert!(!lacking(closed).node_lacks_account());
}

#[test]
fn a_refused_queue_for_first_messages_alone_shows_no_notice() {
    let mut shell = listed();
    for state in [
        LinkState::Partly,
        LinkState::Unreachable,
        LinkState::Connected,
    ] {
        moved(&mut shell, ShellEvent::Runtime(ChatEvent::Link(state)));
        assert!(!shell.node_lacks_account(), "{state:?}");
    }
}

#[test]
fn a_report_about_a_node_that_is_no_longer_saved_is_dropped_and_its_notice_is_gone() {
    let mut shell = probed_over(lacking(listed()), Ok(reached_node(NAME)));
    assert!(shell.node_lacks_account());
    use_typed(&mut shell, "/dns/other.example.org/tcp/2049/p2p/other");
    assert!(!shell.node_lacks_account());
    for says in [OwnNodeSays::NotHeld, OwnNodeSays::Held] {
        assert_eq!(
            refused(&mut shell, report(STORED, says)),
            Refusal::Unexpected
        );
    }
    assert!(!shell.node_lacks_account());
}

#[test]
fn the_notice_stays_when_the_same_node_is_saved_at_a_new_address() {
    let mut shell = probed_over(lacking(listed()), Ok(reached_node(NAME)));
    let (_, id) = STORED.rsplit_once("/p2p/").expect("an address with an id");
    use_typed(
        &mut shell,
        &format!("/dns/moved.example.org/tcp/2049/p2p/{id}"),
    );
    assert!(shell.node_lacks_account());
}

#[test]
fn the_button_of_the_notice_opens_the_nodes_page() {
    let mut shell = lacking(listed());
    let effect = moved(&mut shell, user(UserEvent::NodesPressed));
    assert!(matches!(effect, ShellEffect::ReadNode { .. }), "{effect:?}");
    let page = shell.settings.as_ref().map(|settings| settings.page);
    assert_eq!(page, Some(Page::Nodes));
    assert!(shell.node_lacks_account());
}
