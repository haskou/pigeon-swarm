// SPDX-License-Identifier: AGPL-3.0-only
//! The Nodes page of the settings: every state of the list, of the form to use
//! another node, and of the question about a node that answered with another
//! id; what is drawn in each, and what the controls do through the node
//! backend.

use std::cell::RefCell;
use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::UtcOffset;

use super::history::{loaded, settings_page};
use super::{Run, changed, held};
use crate::components::checkbox::TICKED;
use crate::model::first_run::{NodeForm, NodePhase};
use crate::model::shell::{
    KeepPage, NewStep, NodeCheck, NodeEntryState, NodeQuestion, NodesNews, NodesPage, Op, Page,
    Shell, UseNew,
};
use crate::port::chat::ChatBackend;
use crate::port::doubles::chat::{ChatCall, ChatDouble};
use crate::port::doubles::{
    Call, PLANTED_NODE_ID, ScriptedBackend, different_node, node_address, reached_node,
};
use crate::port::first_run::{
    FirstRunBackend, IdOrigin, NodeAddress, NodeEntry, NodeId, NodeRefusal, ReachedNode, SavedNode,
    Tier,
};
use crate::screens::first_run::BackendHandle;
use crate::screens::shell::handlers::{FieldForm, QuestionPress, ShellControl};
use crate::screens::shell::{ChatHandle, OffsetHandle, ShellView};
use crate::test_probes::{Page as TestPage, assert_name_shows_text, assert_slot_shows_text};

/// The name and port of the entry node of the tests.
const NAME: &str = "node.example.org:2049";

/// The stored address of the entry node of the tests.
const STORED: &str =
    "/dns/node.example.org/tcp/2049/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The id another node answers with.
pub(super) const OTHER: &str = "12D3KooWOtherNodeOfATestNotTheSavedOne";

/// Every refusal of a node, as the page tells them apart.
const REFUSALS: [NodeRefusal; 11] = [
    NodeRefusal::Malformed,
    NodeRefusal::NoPeerId,
    NodeRefusal::Name,
    NodeRefusal::Port,
    NodeRefusal::NoAddress,
    NodeRefusal::LookupFailed,
    NodeRefusal::DestinationRefused,
    NodeRefusal::ConnectionRefused,
    NodeRefusal::IdChanged,
    NodeRefusal::Refused,
    NodeRefusal::Unreachable,
];

/// An entry node the account keeps.
pub(super) fn saved_in(name: &str, address: NodeAddress) -> SavedNode {
    SavedNode::new(
        address,
        name.to_owned(),
        NodeId::new(PLANTED_NODE_ID.to_owned()),
    )
}

/// The entry node of the tests.
pub(super) fn saved() -> SavedNode {
    saved_in(NAME, node_address(STORED))
}

/// The shell at the Nodes page showing `nodes`.
pub(super) fn at(nodes: NodesPage) -> Shell {
    changed(
        settings_page(KeepPage {
            page: Page::Nodes,
            ..loaded(super::history::space(40, None))
        }),
        |shell| shell.nodes = nodes,
    )
}

/// The page with the entry node `check`ed.
pub(super) fn listed(check: NodeCheck) -> NodesPage {
    NodesPage {
        entry: NodeEntryState::Saved {
            node: saved(),
            check,
        },
        ..NodesPage::closed()
    }
}

/// The page with the form in `phase`, holding `typed`.
pub(super) fn form(typed: &str, phase: NodePhase) -> NodesPage {
    NodesPage {
        change: Some(NodeForm {
            entry: NodeEntry::typed(typed.to_owned()),
            phase,
        }),
        ..listed(NodeCheck::Answered)
    }
}

/// The node that was reached, with its id named by `origin`.
fn reached(origin: IdOrigin) -> ReachedNode {
    ReachedNode::new(
        node_address("/dns/other.example.org/tcp/2049/p2p/12D3KooWAnotherNodeOfATest"),
        "other.example.org:2049".to_owned(),
        NodeId::new("12D3KooWAnotherNodeOfATest".to_owned()),
        origin,
        true,
    )
}

/// The page with the question about the new node open.
pub(super) fn question() -> NodesPage {
    let different = different_node(PLANTED_NODE_ID, OTHER);
    NodesPage {
        dialog: Some(Box::new(NodeQuestion::UseNew(UseNew {
            different: different.clone(),
            step: NewStep::Open,
            problem: None,
        }))),
        ..listed(NodeCheck::Different(different))
    }
}

/// The shell at the Nodes page with the question about the new node open.
pub(super) fn at_question() -> Shell {
    at(question())
}

/// The shell at the form that reached a node whose ID is shown whole.
pub(super) fn at_reached() -> Shell {
    at(form(NAME, NodePhase::Reached(reached(IdOrigin::Learned))))
}

/// The shell at the list with the saved ID and the one that answered.
pub(super) fn at_two_ids() -> Shell {
    at(listed(NodeCheck::Different(different_node(
        PLANTED_NODE_ID,
        OTHER,
    ))))
}

/// The states of this page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut states = vec![
        (
            "nodes reading".to_owned(),
            at(NodesPage {
                entry: NodeEntryState::Reading(Op::new(1)),
                ..NodesPage::closed()
            }),
        ),
        ("nodes none".to_owned(), at(NodesPage::closed())),
        (
            "nodes unreadable".to_owned(),
            at(NodesPage {
                entry: NodeEntryState::Unreadable(NodeRefusal::Malformed),
                ..NodesPage::closed()
            }),
        ),
        (
            "nodes checking".to_owned(),
            at(listed(NodeCheck::Checking(Op::new(2)))),
        ),
        ("nodes answered".to_owned(), at(listed(NodeCheck::Answered))),
        (
            "nodes saved".to_owned(),
            at(NodesPage {
                news: NodesNews::Saved,
                ..listed(NodeCheck::Answered)
            }),
        ),
        (
            "nodes switched".to_owned(),
            at(NodesPage {
                news: NodesNews::Switched,
                ..listed(NodeCheck::Answered)
            }),
        ),
        (
            "nodes different".to_owned(),
            at(listed(NodeCheck::Different(different_node(
                PLANTED_NODE_ID,
                OTHER,
            )))),
        ),
        ("nodes question".to_owned(), at(question())),
        (
            "nodes form empty".to_owned(),
            at(form("", NodePhase::Typing { problem: None })),
        ),
        (
            "nodes form checking".to_owned(),
            at(form(NAME, NodePhase::Checking)),
        ),
        (
            "nodes form reached learned".to_owned(),
            at(form(NAME, NodePhase::Reached(reached(IdOrigin::Learned)))),
        ),
        (
            "nodes form reached by id".to_owned(),
            at(form(STORED, NodePhase::Reached(reached(IdOrigin::Typed)))),
        ),
        (
            "nodes form saving".to_owned(),
            at(form(NAME, NodePhase::Saving(reached(IdOrigin::Learned)))),
        ),
    ];
    states.extend(super::saved_nodes::states());
    states.extend(super::node_account::states());
    for refusal in REFUSALS {
        states.push((
            format!("nodes form {refusal:?}"),
            at(form(
                "typed",
                NodePhase::Typing {
                    problem: Some(refusal.clone()),
                },
            )),
        ));
        states.push((
            format!("nodes entry {refusal:?}"),
            at(listed(NodeCheck::NotAnswering(refusal))),
        ));
    }
    states
}

/// An account that keeps the entry node of the tests.
pub(super) fn keeping() -> Rc<ChatDouble> {
    let chat = Rc::new(ChatDouble::new(held()));
    chat.rewrite(|script| script.kept_node = Ok(Some(saved())));
    chat
}

/// The shell at `start`, with `nodes` as the node backend of the window, over
/// an account that keeps the entry node of the tests.
fn run_with(start: Shell, nodes: &Rc<ScriptedBackend>) -> (TestPage, Rc<RefCell<Shell>>) {
    run_over(start, nodes, &keeping())
}

/// As [`run_with`], over the account `chat`.
pub(super) fn run_over(
    start: Shell,
    nodes: &Rc<ScriptedBackend>,
    chat: &Rc<ChatDouble>,
) -> (TestPage, Rc<RefCell<Shell>>) {
    let seen = Rc::new(RefCell::new(start.clone()));
    let mut page = TestPage::open({
        let (chat, seen, nodes) = (Rc::clone(chat), Rc::clone(&seen), Rc::clone(nodes));
        move || {
            let port: Rc<dyn ChatBackend> = chat.clone();
            use_context_provider(|| ChatHandle(port));
            use_context_provider(|| OffsetHandle::fixed(UtcOffset::UTC));
            let backend: Rc<dyn FirstRunBackend> = nodes.clone();
            use_context_provider(|| BackendHandle(backend));
            let shell = use_signal(|| start.clone());
            seen.replace(shell.read().clone());
            rsx! {
                ShellView { shell, tier: Some(Tier::SystemLogin) }
            }
        }
    });
    page.redraw();
    (page, seen)
}

/// The page after `typed` was sent from the form.
fn send(page: &mut TestPage, typed: &str) {
    page.submit(FieldForm::Node.form(), &[(FieldForm::Node.field(), typed)]);
}

/// The html of a state.
fn html_of(nodes: NodesPage) -> String {
    Run::at(at(nodes)).html()
}

#[test]
fn the_menu_has_the_nodes_page_after_networks_and_it_opens_from_it() {
    let mut run = Run::at(settings_page(loaded(super::history::space(40, None))));
    let html = run.html();
    let networks = html.find(">My networks<").expect("networks item");
    let nodes = html.find(">Nodes<").expect("nodes item");
    assert!(networks < nodes, "{html}");
    assert!(run.press(ShellControl::PageNodes));
    assert_eq!(run.model().settings.expect("open").page, Page::Nodes);
}

#[test]
fn the_list_shows_the_entry_node_with_the_end_of_its_id_and_the_other_parts_of_the_page() {
    let html = html_of(listed(NodeCheck::Answered));
    assert!(html.contains("Nodes of your account"), "{html}");
    assert!(
        html.contains("today Pigeon Swarm connects through one of them: the entry node"),
        "{html}"
    );
    assert!(html.contains("Entry node"), "{html}");
    assert!(html.contains("Answered"), "{html}");
    assert!(html.contains(NAME), "{html}");
    // The list labels the id with its last five characters, never the whole id.
    assert!(html.contains("Ends in …JU5SA"), "{html}");
    assert!(!html.contains(PLANTED_NODE_ID), "{html}");
    assert!(html.contains("Use another node as entry"), "{html}");
    assert!(html.contains("Other nodes of your account"), "{html}");
    assert!(html.contains("Switching nodes today"), "{html}");
}

#[test]
fn the_entry_node_says_how_it_answered_when_the_page_opened() {
    assert!(html_of(listed(NodeCheck::Checking(Op::new(1)))).contains("Checking"));
    let answered = html_of(listed(NodeCheck::Answered));
    assert!(answered.contains("Answered"), "{answered}");
    // The open session is on its node or on another one: the chip does not say.
    assert!(!answered.contains("Connected"), "{answered}");
    let not_answering = html_of(listed(NodeCheck::NotAnswering(NodeRefusal::Unreachable)));
    assert!(not_answering.contains("Not answering"), "{not_answering}");
    assert!(
        not_answering.contains("Cannot reach this node"),
        "{not_answering}"
    );
}

#[test]
fn each_way_the_entry_node_did_not_answer_has_its_own_words() {
    let mut titles = std::collections::BTreeSet::new();
    for refusal in [
        NodeRefusal::LookupFailed,
        NodeRefusal::DestinationRefused,
        NodeRefusal::ConnectionRefused,
        NodeRefusal::Refused,
        NodeRefusal::Unreachable,
    ] {
        let html = html_of(listed(NodeCheck::NotAnswering(refusal.clone())));
        let title = html
            .split("<p class=\"note-title\">")
            .nth(1)
            .and_then(|rest| rest.split("</p>").next())
            .unwrap_or_default()
            .to_owned();
        assert!(!title.is_empty(), "{refusal:?}: {html}");
        assert!(titles.insert(title.clone()), "{refusal:?} repeats {title}");
    }
    let html = html_of(listed(NodeCheck::NotAnswering(NodeRefusal::LookupFailed)));
    assert!(html.contains("This name does not lead to a node"), "{html}");
    let html = html_of(listed(NodeCheck::NotAnswering(
        NodeRefusal::DestinationRefused,
    )));
    assert!(
        html.contains("This address is not one a node can be at"),
        "{html}"
    );
    let html = html_of(listed(NodeCheck::NotAnswering(
        NodeRefusal::ConnectionRefused,
    )));
    assert!(html.contains("Nothing accepts the connection"), "{html}");
}

#[test]
fn a_node_that_answered_with_another_id_shows_both_ids_whole_and_the_way_to_use_it() {
    let html = html_of(listed(NodeCheck::Different(different_node(
        PLANTED_NODE_ID,
        OTHER,
    ))));
    assert!(html.contains("A different node answered"), "{html}");
    assert!(html.contains("ID did not match"), "{html}");
    assert!(html.contains("Saved node ID"), "{html}");
    assert!(html.contains("Node ID that answered"), "{html}");
    // The ids are drawn whole, in groups of four, to be compared.
    assert!(html.contains("12D3 KooW D3ec"), "{html}");
    assert!(html.contains("12D3 KooW Othe"), "{html}");
    assert!(html.contains("Use the new node"), "{html}");
}

#[test]
fn the_question_starts_on_keeping_the_saved_id_and_asks_for_the_tick() {
    let html = html_of(question());
    assert!(html.contains("Use the new node?"), "{html}");
    assert!(
        html.contains("Only continue if the owner of the node told you that its ID changed."),
        "{html}"
    );
    assert!(html.contains("New node ID"), "{html}");
    // The tick names the last sixteen characters of the new id.
    assert!(
        html.contains("The owner told me that the new node ID ends in …"),
        "{html}"
    );
    assert!(html.contains(&OTHER[OTHER.len() - 16..]), "{html}");
    assert!(html.contains("required"), "{html}");
    let keep = html.find("Keep the saved ID").expect("the safe answer");
    let before = &html[..keep];
    assert!(
        before
            .rfind("autofocus=true")
            .is_some_and(|at| at > before.rfind("<button").unwrap_or(0)),
        "{html}"
    );
    // Everything behind the question is inert, and the question is not.
    assert!(html.contains("inert"), "{html}");
}

/// The tags of `html` that are not closed by a tag of their own.
const VOID: [&str; 6] = ["input", "br", "img", "hr", "meta", "link"];

/// Whether the text at `at` lies inside an element that has the `inert`
/// attribute.
pub(super) fn inside_inert(html: &str, at: usize) -> bool {
    let mut open: Vec<(String, bool)> = Vec::new();
    let mut rest = &html[..at];
    while let Some(start) = rest.find('<') {
        let Some(end) = rest[start..].find('>') else {
            break;
        };
        let tag = &rest[start + 1..start + end];
        rest = &rest[start + end + 1..];
        if let Some(closing) = tag.strip_prefix('/') {
            let name = closing.trim();
            if let Some(index) = open.iter().rposition(|(open, _)| open == name) {
                open.truncate(index);
            }
        } else if !tag.ends_with('/') {
            let name = tag.split_whitespace().next().unwrap_or_default();
            if !VOID.contains(&name) {
                let inert = tag.contains("inert=");
                open.push((name.to_owned(), inert));
            }
        }
    }
    open.iter().any(|(_, inert)| *inert)
}

#[test]
fn the_probe_of_inert_elements_tells_an_inside_from_an_outside() {
    let html = "<div><main inert=true><p>in</p></main><div role=\"dialog\">out</div></div>";
    assert!(inside_inert(html, html.find("in</p>").expect("inside")));
    assert!(!inside_inert(html, html.find("out").expect("outside")));
}

#[test]
fn the_question_lies_outside_every_inert_element_and_keep_has_the_focus() {
    let html = html_of(question());
    let dialog = html.find("role=\"dialog\"").expect("the question is drawn");
    assert!(!inside_inert(&html, dialog), "{html}");
    let keep = html.find("Keep the saved ID").expect("the safe answer");
    assert!(!inside_inert(&html, keep), "{html}");
    // The page behind it, the menu and the main part, is inert.
    let main = html.find("<main").expect("the page");
    let inert_main = html[main..].find('>').map(|end| &html[main..main + end]);
    assert!(
        inert_main.is_some_and(|tag| tag.contains("inert=")),
        "{html}"
    );
    let aside = html.find("<aside").expect("the menu");
    let inert_aside = html[aside..].find('>').map(|end| &html[aside..aside + end]);
    assert!(
        inert_aside.is_some_and(|tag| tag.contains("inert=")),
        "{html}"
    );
    // The dialog follows the main part, as the other dialogs of the settings.
    assert!(
        dialog > html.find("</main>").expect("the page ends"),
        "{html}"
    );
    // Keep is the one control that takes the focus when the question opens.
    let button = html[..keep].rfind("<button").expect("the Keep button");
    assert!(html[button..keep].contains("autofocus=true"), "{html}");
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");
}

#[test]
fn keeping_the_saved_id_gives_the_focus_back_to_the_button_that_opened_the_question() {
    let different = different_node(PLANTED_NODE_ID, OTHER);
    let mut run = Run::at(at(listed(NodeCheck::Different(different))));
    let opener = |html: &str| -> String {
        let form = html.find("form=\"shell-node-new\"").expect("the opener");
        let start = html[..form].rfind("<button").expect("a button");
        let end = html[form..].find('>').expect("a tag") + form;
        html[start..end].to_owned()
    };
    assert!(!opener(&run.html()).contains("autofocus"), "{}", run.html());
    assert!(run.press(ShellControl::NodeQuestion(QuestionPress::New)));
    run.page.redraw();
    assert!(run.model().nodes.dialog.is_some());
    assert!(run.press(ShellControl::NodeQuestion(QuestionPress::KeepSaved)));
    run.page.redraw();
    assert!(run.model().nodes.dialog.is_none());
    let html = run.html();
    assert!(opener(&html).contains("autofocus=true"), "{html}");
}

#[test]
fn the_form_opens_with_the_help_that_matches_what_is_typed() {
    let empty = html_of(form("", NodePhase::Typing { problem: None }));
    assert!(empty.contains("Use another node as entry"), "{empty}");
    assert!(
        empty.contains("Type or paste the name and port to check the node."),
        "{empty}"
    );
    assert!(empty.contains("Check the node"), "{empty}");
    assert!(
        empty.contains("You keep your current node for now"),
        "{empty}"
    );
    let typed = html_of(form(NAME, NodePhase::Typing { problem: None }));
    assert!(
        typed.contains("Letters, digits, hyphens and dots, then a colon and the port."),
        "{typed}"
    );
    let long = html_of(form(STORED, NodePhase::Typing { problem: None }));
    assert!(
        long.contains(
            "This address includes the node ID, so Pigeon Swarm checks the node against it."
        ),
        "{long}"
    );
}

#[test]
fn the_form_that_checks_has_a_busy_button_and_says_what_it_does() {
    let html = html_of(form(NAME, NodePhase::Checking));
    assert!(html.contains("Checking the node"), "{html}");
    assert!(html.contains("This can take a few seconds."), "{html}");
}

#[test]
fn a_node_that_was_reached_shows_its_whole_id_only_when_nothing_named_it_before() {
    let learned = html_of(form(NAME, NodePhase::Reached(reached(IdOrigin::Learned))));
    assert!(learned.contains("Reached"), "{learned}");
    assert!(learned.contains("12D3 KooW Anot"), "{learned}");
    assert!(
        learned.contains("This first time, Pigeon Swarm takes the ID from the node that answers."),
        "{learned}"
    );
    assert!(learned.contains("Save and use this node"), "{learned}");
    assert!(
        learned.contains("Messages can keep going to your old node"),
        "{learned}"
    );
    assert!(learned.contains("What the node can see"), "{learned}");
    // The same node at another address is no other node, and with no node known
    // there is no old one.
    let same = NodePhase::Reached(reached_node("moved.example.org:2049"));
    let first = NodesPage {
        entry: NodeEntryState::NoNode,
        ..form(NAME, NodePhase::Reached(reached(IdOrigin::Learned)))
    };
    for page in [form("moved.example.org:2049", same), first] {
        let html = html_of(page);
        assert!(html.contains("Save and use this node"), "{html}");
        assert!(!html.contains("your old node"), "{html}");
    }
    let by_id = html_of(form(STORED, NodePhase::Reached(reached(IdOrigin::Typed))));
    assert!(by_id.contains("Ends in …"), "{by_id}");
    assert!(!by_id.contains("12D3 KooW Anot"), "{by_id}");
    assert!(!by_id.contains("This first time"), "{by_id}");
}

#[test]
fn each_refusal_of_the_form_is_a_notice_or_the_help_and_marks_the_field() {
    for refusal in REFUSALS {
        let html = html_of(form(
            "typed",
            NodePhase::Typing {
                problem: Some(refusal.clone()),
            },
        ));
        assert!(html.contains("Check again"), "{refusal:?}: {html}");
        assert!(
            html.contains("<div class=\"field error\">"),
            "{refusal:?}: {html}"
        );
        assert!(
            html.contains("initial_value=\"typed\""),
            "{refusal:?}: {html}"
        );
    }
}

#[test]
fn the_parts_that_are_not_built_are_marked() {
    let list = html_of(listed(NodeCheck::Answered));
    assert!(list.contains("Managing a node you run yourself"), "{list}");
    let open = html_of(form("", NodePhase::Typing { problem: None }));
    assert!(
        open.contains("Choosing the file that holds the address of a node"),
        "{open}"
    );
    let reached = html_of(form(NAME, NodePhase::Reached(reached(IdOrigin::Learned))));
    assert!(
        reached.contains("Saying that a node takes no new accounts"),
        "{reached}"
    );
}

#[test]
fn a_name_from_the_account_or_from_a_node_is_shown_as_text() {
    assert_name_shows_text(|text| {
        let node = saved_in(text, node_address(STORED));
        html_of(NodesPage {
            entry: NodeEntryState::Saved {
                node,
                check: NodeCheck::Answered,
            },
            ..NodesPage::closed()
        })
    });
    assert_name_shows_text(|text| {
        let node = ReachedNode::new(
            node_address(STORED),
            text.to_owned(),
            NodeId::new("12D3KooWAnotherNodeOfATest".to_owned()),
            IdOrigin::Learned,
            true,
        );
        html_of(form(NAME, NodePhase::Reached(node)))
    });
    assert_slot_shows_text(|text| html_of(form(text, NodePhase::Typing { problem: None })));
}

/// A scripted node backend that reaches and saves every node.
pub(super) fn scripted() -> Rc<ScriptedBackend> {
    Rc::new(ScriptedBackend::all_good())
}

/// The nodes `chat` was asked to keep, in order.
fn kept_by(chat: &ChatDouble) -> Vec<ReachedNode> {
    chat.calls()
        .into_iter()
        .filter_map(|call| match call {
            ChatCall::KeepNode(node) => Some(node),
            _ => None,
        })
        .collect()
}

#[test]
fn opening_the_page_reads_the_node_the_account_keeps_and_asks_it_with_its_id() {
    let (nodes, chat) = (scripted(), keeping());
    let (mut page, seen) = run_over(
        settings_page(loaded(super::history::space(40, None))),
        &nodes,
        &chat,
    );
    assert!(page.submit(ShellControl::PageNodes.form().expect("form"), &[]));
    page.redraw();
    assert_eq!(chat.calls(), [ChatCall::NextEvent, ChatCall::KeptNode]);
    assert_eq!(
        nodes.calls(),
        [Call::ReachNodeKeeping(STORED.to_owned(), STORED.to_owned())]
    );
    assert!(matches!(
        &seen.borrow().nodes.entry,
        NodeEntryState::Saved {
            check: NodeCheck::Answered,
            ..
        }
    ));
}

#[test]
fn a_node_that_answers_with_another_id_when_the_page_opens_is_shown_and_not_saved() {
    let nodes = scripted();
    nodes.rewrite(|script| {
        script.node = Some(NodeRefusal::DifferentNode(different_node(
            PLANTED_NODE_ID,
            OTHER,
        )));
    });
    let (mut page, seen) = run_with(
        settings_page(loaded(super::history::space(40, None))),
        &nodes,
    );
    page.submit(ShellControl::PageNodes.form().expect("form"), &[]);
    page.redraw();
    assert!(matches!(
        &seen.borrow().nodes.entry,
        NodeEntryState::Saved {
            check: NodeCheck::Different(_),
            ..
        }
    ));
    assert_eq!(nodes.count(|call| matches!(call, Call::SaveNode(_))), 0);
    let html = page.html();
    assert!(html.contains("A different node answered"), "{html}");
}

#[test]
fn a_typed_node_is_checked_shown_and_saved_by_the_two_presses() {
    let (nodes, chat) = (scripted(), keeping());
    let (mut page, seen) = run_over(at(listed(NodeCheck::Answered)), &nodes, &chat);
    assert!(page.submit(ShellControl::NodeChange.form().expect("form"), &[]));
    page.redraw();
    send(&mut page, "other.example.org:2049");
    page.redraw();
    assert_eq!(
        nodes.calls(),
        [Call::ReachNodeKeeping(
            "other.example.org:2049".to_owned(),
            STORED.to_owned()
        )]
    );
    assert_eq!(kept_by(&chat), []);
    assert!(matches!(
        seen.borrow().nodes.change.as_ref().map(|form| &form.phase),
        Some(NodePhase::Reached(_))
    ));
    assert!(page.html().contains("Save and use this node"));
    assert!(page.submit(ShellControl::NodeUse.form().expect("form"), &[]));
    page.redraw();
    assert_eq!(nodes.count(|call| matches!(call, Call::SaveNode(_))), 1);
    assert_eq!(kept_by(&chat), [reached_node("other.example.org:2049")]);
    // The node that answers has the id of the one the page keeps.
    assert_eq!(seen.borrow().nodes.news, NodesNews::Saved);
    let html = page.html();
    assert!(
        html.contains("Pigeon Swarm connects through this node the next time you unlock it. Nothing on this device is deleted."),
        "{html}"
    );
    assert!(html.contains("Answered"), "{html}");
    assert!(!html.contains("Connected"), "{html}");
}

#[test]
fn a_node_the_account_does_not_keep_is_not_saved_and_the_page_shows_the_earlier_one() {
    let (nodes, chat) = (scripted(), keeping());
    chat.rewrite(|script| script.keep_node = Err(NodeRefusal::NotSaved));
    let (mut page, seen) = run_over(at(listed(NodeCheck::Answered)), &nodes, &chat);
    assert!(page.submit(ShellControl::NodeChange.form().expect("form"), &[]));
    page.redraw();
    send(&mut page, "other.example.org:2049");
    page.redraw();
    assert!(page.submit(ShellControl::NodeUse.form().expect("form"), &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("The node could not be saved"), "{html}");
    assert!(!html.contains("the next time you unlock it"), "{html}");
    let page = seen.borrow().nodes.clone();
    assert_eq!(page.news, NodesNews::None);
    assert!(
        matches!(&page.entry, NodeEntryState::Saved { node, .. } if *node == saved()),
        "{:?}",
        page.entry
    );
}

#[test]
fn the_new_node_is_saved_only_with_the_tick_and_it_is_the_one_that_was_shown() {
    let nodes = scripted();
    let (mut page, seen) = run_with(at(question()), &nodes);
    // Without the tick the press carries nothing and saves nothing.
    page.submit(FieldForm::UseNew.form(), &[]);
    page.redraw();
    assert_eq!(nodes.count(|call| matches!(call, Call::SaveNode(_))), 0);
    assert!(seen.borrow().nodes.dialog.is_some());
    page.submit(
        FieldForm::UseNew.form(),
        &[(FieldForm::UseNew.field(), TICKED)],
    );
    page.redraw();
    let saved_addresses: Vec<String> = nodes
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            Call::SaveNode(address) => Some(address),
            _ => None,
        })
        .collect();
    assert_eq!(saved_addresses.len(), 1, "{saved_addresses:?}");
    assert!(saved_addresses[0].ends_with(OTHER), "{saved_addresses:?}");
    assert!(seen.borrow().nodes.dialog.is_none());
}

#[test]
fn keeping_the_saved_id_closes_the_question_and_saves_nothing() {
    let nodes = scripted();
    let (mut page, seen) = run_with(at(question()), &nodes);
    assert!(
        page.submit(
            ShellControl::NodeQuestion(QuestionPress::KeepSaved)
                .form()
                .expect("form"),
            &[]
        )
    );
    page.redraw();
    assert!(seen.borrow().nodes.dialog.is_none());
    assert_eq!(nodes.count(|call| matches!(call, Call::SaveNode(_))), 0);
}

#[test]
fn a_refusal_of_the_backend_is_shown_on_the_form() {
    // One refusal proves the wiring; what each one does is the table of the
    // first-run form.
    let refusal = NodeRefusal::LookupFailed;
    let nodes = scripted();
    nodes.rewrite(|script| script.node = Some(refusal.clone()));
    let (mut page, seen) = run_with(at(listed(NodeCheck::Answered)), &nodes);
    page.submit(ShellControl::NodeChange.form().expect("form"), &[]);
    page.redraw();
    send(&mut page, "typed.example.org:1");
    page.redraw();
    assert_eq!(
        seen.borrow()
            .nodes
            .change
            .as_ref()
            .map(|form| form.phase.clone()),
        Some(NodePhase::Typing {
            problem: Some(refusal)
        })
    );
}

#[test]
fn the_question_about_a_new_node_scrolls_inside_to_what_comes_new_in_it() {
    let html = Run::at(at_question()).html();
    assert!(html.contains("class=\"dialog scrolls\""), "{html}");
    assert!(!html.contains("asked-again"), "{html}");
    let mut refused = question();
    if let Some(NodeQuestion::UseNew(question)) = refused.dialog.as_deref_mut() {
        question.problem = Some(NodeRefusal::Unreachable);
    }
    let html = Run::at(at(refused)).html();
    // The reason has the focus.
    let reason = "<div class=\"asked-again\" tabindex=\"-1\" autofocus=true><div class=\"note";
    assert!(html.contains(reason), "{html}");
}
