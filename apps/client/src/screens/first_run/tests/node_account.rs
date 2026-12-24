// SPDX-License-Identifier: AGPL-3.0-only
//! The node step of an account that an unlock opened, when the node does not
//! have the account: the ask, the refusal and the question over the step.

use dioxus::html::input_data::keyboard_types::Key;

use super::unlock::on_the_form;
use super::{Run, created, node_form, reached_node, say};
use crate::components::checkbox::TICKED;
use crate::model::account_at::{Without, first_sentence};
use crate::model::first_run::{NodeFor, NodePhase, NodeStep, Session, Stage};
use crate::port::account_at::{AccountAt, Elsewhere};
use crate::port::doubles::{Call, Script};
use crate::port::first_run::{NodeRefusal, Tier};
use crate::screens::first_run::forms;
use crate::screens::first_run::handlers::Control;
use crate::test_probes::{asking_in_dialog, key_press};
use crate::text::common::words as common;
use crate::text::first_run::node as step_key;
use crate::text::node_account::account as key;

/// The address of the node of these tests.
const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/node-of-a-test";

/// Why the person can be asked.
const REASONS: [Without; 3] = [Without::NotWorking, Without::NoneKnown, Without::NeitherHas];

/// The node step after an unlock, in `phase`.
fn step(phase: NodePhase) -> Stage {
    Stage::Node(NodeStep {
        form: node_form(NODE, phase),
        purpose: NodeFor::OpenedAccount { unreadable: false },
    })
}

/// The states of this module, by name.
pub(super) fn states() -> Vec<(String, Stage, Session)> {
    let mut phases = vec![(
        "opened node asked".to_owned(),
        NodePhase::Asking(reached_node(NODE)),
    )];
    for why in REASONS {
        let phase = NodePhase::Deciding(reached_node(NODE), why);
        phases.push((format!("opened node without {why:?}"), phase));
    }
    for refusal in [
        NodeRefusal::AccountElsewhere,
        NodeRefusal::AccountNotChecked,
    ] {
        let problem = Some(refusal);
        phases.push((
            format!("opened node {problem:?}"),
            NodePhase::Typing { problem },
        ));
    }
    phases
        .into_iter()
        .map(|(name, phase)| (name, step(phase), created(Tier::SystemLogin)))
        .collect()
}

/// The step after an unlock and after "Use this node", over a node that gives
/// `answer`, or none yet.
fn used(answer: Option<AccountAt>) -> Run {
    let mut script = Script::all_good();
    script.account_at = answer;
    let mut run = on_the_form(script);
    let password = [(forms::PASSWORD, "a password of a test")];
    assert!(run.submit(Control::UnlockSubmit, &password));
    run.take_node(NODE);
    run
}

/// Whether `run` saved a node or handed the account over.
fn wrote(run: &Run) -> bool {
    run.backend
        .calls()
        .iter()
        .any(|call| matches!(call, Call::SaveNode(_) | Call::OpenUnlocked(_)))
}

#[test]
fn while_the_node_is_asked_back_works_and_nothing_is_saved() {
    let mut run = used(None);
    assert!(
        run.backend
            .calls()
            .contains(&Call::AccountAt(NODE.to_owned()))
    );
    let html = run.html();
    assert_eq!(html.matches(&say(key::ASKING)).count(), 1, "{html}");
    assert!(html.contains(&say(step_key::CHECKING_BUTTON)), "{html}");
    let back = format!(">{}</button>", say(common::BACK));
    assert_eq!(html.matches(&back).count(), 1, "{html}");
    // The row of the buttons follows the text: a rule of the sheet brings it into
    // sight.
    let after = html.split_once(&say(key::ASKING)).expect("the text").1;
    assert!(after.starts_with("</p><div class=\"actions\">"), "{html}");
    assert!(!wrote(&run));
    assert!(run.press(Control::NodeBack));
    assert!(!run.html().contains(&say(key::ASKING)));
    assert!(!wrote(&run));
    assert!(!run.model().is_finished());
}

#[test]
fn a_node_that_is_refused_or_not_checked_is_not_saved_and_says_why() {
    for (answer, title, text) in [
        (
            AccountAt::NotHeld(Elsewhere::Serves),
            key::REFUSED_TITLE,
            key::REFUSED_TEXT,
        ),
        (
            AccountAt::NotChecked,
            key::UNCHECKED_TITLE,
            key::UNCHECKED_TEXT,
        ),
    ] {
        let run = used(Some(answer));
        let html = run.html();
        for words in [title, text] {
            assert_eq!(html.matches(&say(words)).count(), 1, "{answer:?}: {html}");
        }
        assert!(!html.contains("aria-invalid=\"true\""), "{html}");
        assert!(!wrote(&run), "{answer:?}");
    }
}

#[test]
fn the_question_covers_the_step_and_saves_only_with_the_tick() {
    let mut run = used(Some(AccountAt::NotHeld(Elsewhere::NoneKnown)));
    let html = run.html();
    let (_, dialog) = html.split_once("role=\"dialog\"").expect("the question");
    for words in [
        key::QUESTION_TITLE,
        first_sentence(Without::NoneKnown),
        key::QUESTION_TEXT,
        key::QUESTION_MORE,
        key::QUESTION_BOX,
        key::QUESTION_USE,
    ] {
        assert_eq!(dialog.matches(&say(words)).count(), 1, "{dialog}");
    }
    assert!(!wrote(&run));
    run.submit(Control::NodeWithoutUse, &[]);
    assert!(!wrote(&run));
    run.submit(Control::NodeWithoutUse, &[(forms::UNDERSTOOD, TICKED)]);
    assert!(run.backend.calls().ends_with(&[
        Call::AccountAt(NODE.to_owned()),
        Call::SaveNode(NODE.to_owned()),
        Call::OpenUnlocked(NODE.to_owned()),
    ]));
}

#[test]
fn cancel_has_the_focus_and_escape_means_the_same() {
    for why in REASONS {
        let deciding = || step(NodePhase::Deciding(reached_node(NODE), why));
        let mut run = Run::at(deciding(), created(Tier::SystemLogin));
        let html = run.html();
        let (asking, closes) = asking_in_dialog(&html);
        assert!(closes, "{asking}");
        run.page.send_last("keydown", key_press(Key::Escape));
        let after_escape = run.stage();
        assert!(!run.html().contains("role=\"dialog\""));
        let mut run = Run::at(deciding(), created(Tier::SystemLogin));
        assert!(run.press(Control::NodeWithoutCancel));
        assert_eq!(run.stage(), after_escape);
        assert!(!wrote(&run));
    }
}
