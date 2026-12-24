// SPDX-License-Identifier: AGPL-3.0-only
//! The Nodes page of the settings: the entry node read and asked once when the
//! page opens, the form to use another node, and the question that asks
//! whether to use a node that answered with another id.

use super::conversation::listed;
use super::{moved, refused, user};
use crate::model::first_run::{NodeForm, NodePhase};
use crate::model::shell::strings::nodes::{SAVED, SWITCHED, chip};
use crate::model::shell::{
    NewStep, NodeCheck, NodeEntryState, NodeQuestion, NodesNews, Op, Page, PortAnswer, Refusal,
    Shell, ShellEffect, ShellEvent, UserEvent,
};
use crate::port::account_at::AccountAt;
use crate::port::doubles::{PLANTED_NODE_ID, different_node, node_address, reached_node};
use crate::port::first_run::{NodeEntry, NodeId, NodeRefusal, ReachedNode, SavedNode};
use crate::test_probes::{english, spanish};
use crate::text::look::ChipTone;

/// The name and port of the entry node of the tests.
pub(super) const NAME: &str = "node.example.org:2049";

/// The stored address of the entry node of the tests.
pub(super) const STORED: &str =
    "/dns/node.example.org/tcp/2049/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The id another node answers with.
const OTHER: &str = "12D3KooWOtherNodeOfATestNotTheSavedOne";

/// The answer `answer`.
fn port(answer: PortAnswer) -> ShellEvent {
    ShellEvent::Port(answer)
}

/// The entry node the account keeps.
pub(super) fn saved() -> SavedNode {
    SavedNode::new(
        node_address(STORED),
        NAME.to_owned(),
        NodeId::new(PLANTED_NODE_ID.to_owned()),
    )
}

/// The operation `effect` carries.
#[track_caller]
pub(super) fn op_of(effect: &ShellEffect) -> Op {
    let (ShellEffect::ReadNode { op }
    | ShellEffect::ProbeNode { op, .. }
    | ShellEffect::ReachNode { op, .. }
    | ShellEffect::AskAccount { op, .. }
    | ShellEffect::SaveNode { op, .. }
    | ShellEffect::RemoveNode { op, .. }) = effect
    else {
        panic!("no operation in {effect:?}");
    };
    *op
}

/// The settings, opened on the Nodes page: the node of the account is read, and the answer
/// names `saved`. Gives the shell and the effect that asks the node.
fn nodes_page(saved: Option<SavedNode>) -> (Shell, ShellEffect) {
    nodes_page_over(listed(), saved)
}

/// As [`nodes_page`], over the shell `start`.
pub(super) fn nodes_page_over(start: Shell, saved: Option<SavedNode>) -> (Shell, ShellEffect) {
    let mut shell = start;
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let read = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Nodes)),
    );
    assert!(matches!(read, ShellEffect::ReadNode { .. }), "{read:?}");
    let effect = moved(
        &mut shell,
        port(PortAnswer::NodeRead {
            op: op_of(&read),
            answer: Ok(saved),
            listed: None,
        }),
    );
    (shell, effect)
}

/// The Nodes page after the entry node answered with `answer`.
pub(super) fn probed(answer: Result<crate::port::first_run::ReachedNode, NodeRefusal>) -> Shell {
    probed_over(listed(), answer)
}

/// As [`probed`], over the shell `start`.
pub(super) fn probed_over(
    start: Shell,
    answer: Result<crate::port::first_run::ReachedNode, NodeRefusal>,
) -> Shell {
    let (mut shell, ask) = nodes_page_over(start, Some(saved()));
    moved(
        &mut shell,
        port(PortAnswer::NodeProbed {
            op: op_of(&ask),
            answer,
        }),
    );
    shell
}

/// What asking the entry node found.
#[track_caller]
fn check_of(shell: &Shell) -> NodeCheck {
    let NodeEntryState::Saved { check, .. } = &shell.nodes.entry else {
        panic!("no saved node: {:?}", shell.nodes.entry);
    };
    check.clone()
}

/// The form to use another node, open on the page of `shell`.
fn open_form(shell: &mut Shell) {
    moved(shell, user(UserEvent::NodeChangePressed));
}

/// The form submitted with `typed`: the effect that reaches the node.
pub(super) fn submit(shell: &mut Shell, typed: &str) -> ShellEffect {
    moved(
        shell,
        user(UserEvent::NodeSubmitted(NodeEntry::typed(typed.to_owned()))),
    )
}

/// The press `press`, which uses a node: the effect that asks the node for the
/// account, and nothing else.
#[track_caller]
pub(super) fn ask(shell: &mut Shell, press: UserEvent) -> ShellEffect {
    let ask = moved(shell, user(press));
    assert!(matches!(ask, ShellEffect::AskAccount { .. }), "{ask:?}");
    ask
}

/// The press `press`, which uses a node, and the node has the account: the
/// effect that saves it.
#[track_caller]
pub(super) fn used(shell: &mut Shell, press: UserEvent) -> ShellEffect {
    let op = op_of(&ask(shell, press));
    let answer = AccountAt::Held;
    moved(shell, port(PortAnswer::AccountAsked { op, answer }))
}

/// The Nodes page of `shell`, with no form open: the node `typed` is typed,
/// reached, used and saved.
pub(super) fn use_typed(shell: &mut Shell, typed: &str) {
    open_form(shell);
    let reach = submit(shell, typed);
    moved(
        shell,
        port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Ok(reached_node(typed)),
        }),
    );
    let save = used(shell, UserEvent::NodeUsePressed);
    moved(
        shell,
        port(PortAnswer::NodeSaved {
            op: op_of(&save),
            answer: Ok(()),
            listed: None,
        }),
    );
}

#[test]
fn the_page_reads_the_entry_node_and_asks_it_once_with_the_id_it_was_saved_with() {
    let (shell, ask) = nodes_page(Some(saved()));
    let ShellEffect::ProbeNode { node, .. } = &ask else {
        panic!("{ask:?}");
    };
    // The saved node is asked with its id, so the answer of another node is
    // told apart from no answer.
    assert_eq!(node, &saved());
    assert!(matches!(
        check_of(&shell),
        NodeCheck::Checking(op) if op == op_of(&ask)
    ));
}

#[test]
fn an_account_that_keeps_no_node_asks_nothing() {
    let (shell, effect) = nodes_page(None);
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(shell.nodes.entry, NodeEntryState::NoNode);
}

#[test]
fn a_kept_node_that_cannot_be_read_is_said_and_asks_nothing() {
    let mut shell = listed();
    moved(&mut shell, user(UserEvent::SettingsPressed));
    let read = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Nodes)),
    );
    let effect = moved(
        &mut shell,
        port(PortAnswer::NodeRead {
            op: op_of(&read),
            answer: Err(NodeRefusal::Malformed),
            listed: None,
        }),
    );
    assert_eq!(effect, ShellEffect::None);
    assert_eq!(
        shell.nodes.entry,
        NodeEntryState::Unreadable(NodeRefusal::Malformed)
    );
}

#[test]
fn the_page_is_read_again_only_when_it_is_opened_from_another_page() {
    let (mut shell, _) = nodes_page(Some(saved()));
    let again = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Nodes)),
    );
    assert_eq!(again, ShellEffect::None);
    moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Privacy)),
    );
    let reopened = moved(
        &mut shell,
        user(UserEvent::SettingsPagePressed(Page::Nodes)),
    );
    assert!(matches!(reopened, ShellEffect::ReadNode { .. }));
}

#[test]
fn an_answer_with_the_saved_id_is_connected() {
    let shell = probed(Ok(reached_node(NAME)));
    assert_eq!(check_of(&shell), NodeCheck::Answered);
}

#[test]
fn every_way_the_entry_node_does_not_answer_is_told_apart() {
    let refusals = [
        NodeRefusal::LookupFailed,
        NodeRefusal::DestinationRefused,
        NodeRefusal::ConnectionRefused,
        NodeRefusal::IdChanged,
        NodeRefusal::Refused,
        NodeRefusal::Unreachable,
    ];
    for refusal in refusals {
        let shell = probed(Err(refusal.clone()));
        assert_eq!(check_of(&shell), NodeCheck::NotAnswering(refusal));
    }
}

#[test]
fn the_chip_of_the_entry_node_says_what_the_notice_says() {
    use crate::text::shell::nodes as key;
    let different = different_node(PLANTED_NODE_ID, OTHER);
    let rows = [
        (
            NodeCheck::Checking(Op::new(1)),
            ChipTone::Quiet,
            key::CHIP_CHECKING,
        ),
        (NodeCheck::Answered, ChipTone::Good, key::CHIP_ANSWERED),
        (
            NodeCheck::Different(different),
            ChipTone::Warn,
            key::CHIP_DIFFERENT,
        ),
        // The id changed: a node answered, with another id.
        (
            NodeCheck::NotAnswering(NodeRefusal::IdChanged),
            ChipTone::Warn,
            key::CHIP_DIFFERENT,
        ),
        (
            NodeCheck::NotAnswering(NodeRefusal::ConnectionRefused),
            ChipTone::Warn,
            key::CHIP_NOT_ANSWERING,
        ),
        (
            NodeCheck::NotAnswering(NodeRefusal::Unreachable),
            ChipTone::Warn,
            key::CHIP_NOT_ANSWERING,
        ),
    ];
    for (check, tone, label) in rows {
        assert_eq!(chip(&check), (tone, label), "{check:?}");
    }
}

#[test]
fn a_node_that_answers_with_another_id_is_shown_and_nothing_is_saved() {
    let different = different_node(PLANTED_NODE_ID, OTHER);
    let shell = probed(Err(NodeRefusal::DifferentNode(different.clone())));
    assert_eq!(check_of(&shell), NodeCheck::Different(different));
    assert_eq!(shell.nodes.news, NodesNews::None);
}

#[test]
fn an_answer_of_an_operation_that_is_not_waiting_is_refused() {
    let (mut shell, ask) = nodes_page(Some(saved()));
    let stale = Op::new(op_of(&ask).value().wrapping_add(100));
    let refusal = refused(
        &mut shell,
        port(PortAnswer::NodeProbed {
            op: stale,
            answer: Ok(reached_node(NAME)),
        }),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn the_form_opens_empty_and_closes_with_back() {
    let (mut shell, _) = nodes_page(Some(saved()));
    open_form(&mut shell);
    assert_eq!(shell.nodes.change, Some(NodeForm::empty()));
    moved(&mut shell, user(UserEvent::NodeLeft));
    assert_eq!(shell.nodes.change, None);
}

#[test]
fn a_typed_node_is_reached_shown_and_saved_only_when_the_person_uses_it() {
    let (mut shell, _) = nodes_page(Some(saved()));
    open_form(&mut shell);
    let reach = submit(&mut shell, "other.example.org:2049");
    let ShellEffect::ReachNode { op, entry, kept } = &reach else {
        panic!("{reach:?}");
    };
    assert_eq!(entry.text(), "other.example.org:2049");
    assert_eq!(kept, &Some(saved()));
    assert!(matches!(
        shell.nodes.change.as_ref().map(|form| &form.phase),
        Some(NodePhase::Checking)
    ));
    let reached = reached_node("other.example.org:2049");
    moved(
        &mut shell,
        port(PortAnswer::NodeReached {
            op: *op,
            answer: Ok(reached.clone()),
        }),
    );
    assert!(matches!(
        shell.nodes.change.as_ref().map(|form| &form.phase),
        Some(NodePhase::Reached(_))
    ));
    // Nothing is saved yet: the entry node is still the old one.
    assert!(matches!(
        &shell.nodes.entry,
        NodeEntryState::Saved { node, .. } if node.name_and_port() == NAME
    ));
    let save = used(&mut shell, UserEvent::NodeUsePressed);
    let ShellEffect::SaveNode { op, node } = &save else {
        panic!("{save:?}");
    };
    assert_eq!(node, &reached);
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op: *op,
            answer: Ok(()),
            listed: None,
        }),
    );
    assert_eq!(shell.nodes.change, None);
    assert_eq!(shell.nodes.news, NodesNews::Saved);
    assert!(matches!(
        &shell.nodes.entry,
        NodeEntryState::Saved { node, check: NodeCheck::Answered }
            if node.name_and_port() == "other.example.org:2049"
                && node.address() == reached.address()
                && node.id() == reached.id()
    ));
}

/// What the page says after `node` was typed, reached, used and saved over the
/// page of `shell`, and the words of its chip.
fn news_after(mut shell: Shell, node: &ReachedNode) -> (NodesNews, String) {
    open_form(&mut shell);
    let reach = submit(&mut shell, node.name_and_port());
    moved(
        &mut shell,
        port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Ok(node.clone()),
        }),
    );
    let save = used(&mut shell, UserEvent::NodeUsePressed);
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op: op_of(&save),
            answer: Ok(()),
            listed: None,
        }),
    );
    let (_, words) = chip(&check_of(&shell));
    (shell.nodes.news.clone(), english().plain(words).to_string())
}

#[test]
fn only_a_save_in_place_of_a_node_with_another_id_speaks_of_the_old_node() {
    let same = reached_node("other.example.org:2049");
    let another = different_node(PLANTED_NODE_ID, OTHER)
        .answered_node()
        .clone();
    // The same node, which the page keeps, at another address.
    assert_eq!(same.id(), saved().id());
    assert_ne!(same.address(), saved().address());
    let known = || nodes_page(Some(saved())).0;
    let none = || nodes_page(None).0;
    // (the page before, the node, whether an old node is spoken of)
    for (page, node, old) in [
        (known(), &same, false),
        (none(), &same, false),
        (none(), &another, false),
        (known(), &another, true),
    ] {
        let (news, chip) = news_after(page, node);
        let notice = match news {
            NodesNews::Saved => SAVED,
            NodesNews::Switched => SWITCHED,
            NodesNews::None | NodesNews::Removed(_) | NodesNews::NotRemoved(_) => {
                panic!("nothing was saved: {news:?}")
            }
        };
        let said = english().plain(notice.text).to_string();
        assert!(
            said.starts_with(
                "Pigeon Swarm connects through this node the next time you unlock it. "
            ),
            "{said}"
        );
        assert!(
            said.ends_with("Nothing on this device is deleted."),
            "{said}"
        );
        assert_eq!(said.contains("your old node"), old, "{said}");
        let said = spanish().plain(notice.text).to_string();
        assert_eq!(said.contains("tu nodo anterior"), old, "{said}");
        // The open session is not on the saved node.
        assert_eq!(chip, "Answered");
    }
}

#[test]
fn a_refusal_keeps_the_typed_text_and_says_why() {
    // The form is the one of the first run: the table of what each refusal
    // does is tested there; this proves the page wires the answer to it.
    let (mut shell, _) = nodes_page(Some(saved()));
    open_form(&mut shell);
    let reach = submit(&mut shell, "typed.example.org:1");
    moved(
        &mut shell,
        port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Err(NodeRefusal::ConnectionRefused),
        }),
    );
    let form = shell.nodes.change.expect("the form stays open");
    assert_eq!(form.entry.text(), "typed.example.org:1");
    assert_eq!(
        form.phase,
        NodePhase::Typing {
            problem: Some(NodeRefusal::ConnectionRefused)
        }
    );
}

#[test]
fn a_node_that_cannot_be_written_stays_on_the_form_and_the_entry_node_is_unchanged() {
    let (mut shell, _) = nodes_page(Some(saved()));
    open_form(&mut shell);
    let reach = submit(&mut shell, "other.example.org:2049");
    moved(
        &mut shell,
        port(PortAnswer::NodeReached {
            op: op_of(&reach),
            answer: Ok(reached_node("other.example.org:2049")),
        }),
    );
    let save = used(&mut shell, UserEvent::NodeUsePressed);
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op: op_of(&save),
            answer: Err(NodeRefusal::NotSaved),
            listed: None,
        }),
    );
    assert_eq!(shell.nodes.news, NodesNews::None);
    assert_eq!(
        shell.nodes.change.map(|form| form.phase),
        Some(NodePhase::Typing {
            problem: Some(NodeRefusal::NotSaved)
        })
    );
    assert!(matches!(
        &shell.nodes.entry,
        NodeEntryState::Saved { node, .. } if node.name_and_port() == NAME
    ));
}

#[test]
fn the_form_is_busy_while_the_node_is_asked_and_cannot_be_left() {
    let (mut shell, _) = nodes_page(Some(saved()));
    open_form(&mut shell);
    submit(&mut shell, "other.example.org:2049");
    assert_eq!(
        refused(&mut shell, user(UserEvent::NodeLeft)),
        Refusal::Busy
    );
    assert_eq!(
        refused(
            &mut shell,
            user(UserEvent::NodeSubmitted(NodeEntry::typed(
                "again:1".to_owned()
            )))
        ),
        Refusal::Busy
    );
}

#[test]
fn the_answer_of_another_operation_does_not_land_on_the_form() {
    let (mut shell, _) = nodes_page(Some(saved()));
    open_form(&mut shell);
    let reach = submit(&mut shell, "other.example.org:2049");
    let stale = Op::new(op_of(&reach).value().wrapping_add(100));
    assert_eq!(
        refused(
            &mut shell,
            port(PortAnswer::NodeReached {
                op: stale,
                answer: Ok(reached_node("other.example.org:2049")),
            })
        ),
        Refusal::Unexpected
    );
}

#[test]
fn a_press_of_the_form_with_no_form_open_is_refused() {
    let (mut shell, _) = nodes_page(Some(saved()));
    for event in [UserEvent::NodeUsePressed, UserEvent::NodeLeft] {
        assert_eq!(refused(&mut shell, user(event)), Refusal::Unexpected);
    }
}

/// The page with the question about the new node open, and the node that
/// answered.
pub(super) fn question() -> (Shell, crate::port::first_run::DifferentNode) {
    let different = different_node(PLANTED_NODE_ID, OTHER);
    let shell = question_over(listed(), &different);
    (shell, different)
}

/// The shell `start` with the settings open on the Nodes page and the question
/// about the node `different` open.
pub(super) fn question_over(
    start: Shell,
    different: &crate::port::first_run::DifferentNode,
) -> Shell {
    let mut shell = probed_over(start, Err(NodeRefusal::DifferentNode(different.clone())));
    moved(&mut shell, user(UserEvent::NodeNewPressed));
    shell
}

/// The node of the question of the tests, for the lists of dialogs.
pub(super) fn another_node() -> crate::port::first_run::DifferentNode {
    different_node(PLANTED_NODE_ID, OTHER)
}

#[test]
fn the_question_opens_only_on_a_node_that_answered_with_another_id() {
    let (mut shell, _) = nodes_page(Some(saved()));
    assert_eq!(
        refused(&mut shell, user(UserEvent::NodeNewPressed)),
        Refusal::Unexpected
    );
    let mut answered = probed(Ok(reached_node(NAME)));
    assert_eq!(
        refused(&mut answered, user(UserEvent::NodeNewPressed)),
        Refusal::Unexpected
    );
}

#[test]
fn the_new_node_is_not_used_unless_the_box_was_ticked() {
    let (mut shell, _) = question();
    let refusal = refused(
        &mut shell,
        user(UserEvent::NodeNewConfirmed { ticked: false }),
    );
    assert_eq!(refusal, Refusal::Unexpected);
}

#[test]
fn keeping_the_saved_id_closes_the_question_and_changes_nothing() {
    let (mut shell, different) = question();
    moved(&mut shell, user(UserEvent::NodeKeepPressed));
    assert_eq!(shell.nodes.dialog, None);
    assert_eq!(check_of(&shell), NodeCheck::Different(different));
    assert_eq!(shell.nodes.news, NodesNews::None);
}

#[test]
fn the_node_that_is_saved_is_the_one_that_was_shown_in_the_question() {
    let (mut shell, different) = question();
    let save = used(&mut shell, UserEvent::NodeNewConfirmed { ticked: true });
    let ShellEffect::SaveNode { op, node } = &save else {
        panic!("{save:?}");
    };
    // The id that was shown, never whatever answers next.
    assert_eq!(node, different.answered_node());
    assert_eq!(node.id().text(), OTHER);
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op: *op,
            answer: Ok(()),
            listed: None,
        }),
    );
    assert_eq!(shell.nodes.dialog, None);
    // The node before it had another id.
    assert_eq!(shell.nodes.news, NodesNews::Switched);
    assert!(matches!(
        &shell.nodes.entry,
        NodeEntryState::Saved { node, check: NodeCheck::Answered } if node.id().text() == OTHER
    ));
}

#[test]
fn a_new_node_that_cannot_be_written_leaves_the_question_open_with_the_reason() {
    let (mut shell, different) = question();
    let save = used(&mut shell, UserEvent::NodeNewConfirmed { ticked: true });
    moved(
        &mut shell,
        port(PortAnswer::NodeSaved {
            op: op_of(&save),
            answer: Err(NodeRefusal::NotSaved),
            listed: None,
        }),
    );
    let Some(NodeQuestion::UseNew(open)) = shell.nodes.dialog.as_deref() else {
        panic!("the question stays: {:?}", shell.nodes.dialog);
    };
    assert_eq!(open.problem, Some(NodeRefusal::NotSaved));
    assert_eq!(open.step, NewStep::Open);
    assert_eq!(check_of(&shell), NodeCheck::Different(different));
}

#[test]
fn the_question_is_busy_while_the_node_is_saved() {
    let (mut shell, _) = question();
    used(&mut shell, UserEvent::NodeNewConfirmed { ticked: true });
    for event in [
        UserEvent::NodeKeepPressed,
        UserEvent::NodeNewConfirmed { ticked: true },
    ] {
        assert_eq!(refused(&mut shell, user(event)), Refusal::Busy);
    }
}
