// SPDX-License-Identifier: AGPL-3.0-only
//! The form of a node that is asked for the account: what each answer comes to,
//! what the question takes, and that only the signed words are shown.

use super::{
    CLOSED, MISSING, REFUSED, UNCHECKED, Verdict, Without, WithoutPress, first_sentence, verdict,
};
use crate::model::first_run::node::FormWork;
use crate::model::first_run::{NodeForm, NodePhase, Refusal};
use crate::port::account_at::{AccountAt, Elsewhere};
use crate::port::doubles::reached_node;
use crate::port::first_run::{NodeEntry, NodeRefusal};
use crate::test_probes::english;

/// The name and port of the node of the tests.
const NAME: &str = "mynode.example.org:2049";

/// The form in `phase`.
fn form(phase: NodePhase) -> NodeForm {
    NodeForm {
        entry: NodeEntry::typed(NAME.to_owned()),
        phase,
    }
}

/// The phase that shows the refusal `problem` over the open field.
fn typing(problem: NodeRefusal) -> NodePhase {
    NodePhase::Typing {
        problem: Some(problem),
    }
}

/// The question about the node, asked for `why`.
fn deciding(why: Without) -> NodePhase {
    NodePhase::Deciding(reached_node(NAME), why)
}

#[test]
fn each_answer_has_its_own_end_and_only_held_saves_without_a_question() {
    let node = || reached_node(NAME);
    let nothing = || FormWork::Nothing;
    for (answer, phase, work) in [
        (
            AccountAt::Held,
            NodePhase::Saving(node()),
            FormWork::Save(node()),
        ),
        (
            AccountAt::NotHeld(Elsewhere::Serves),
            typing(NodeRefusal::AccountElsewhere),
            nothing(),
        ),
        (
            AccountAt::NotChecked,
            typing(NodeRefusal::AccountNotChecked),
            nothing(),
        ),
        (
            AccountAt::NotHeld(Elsewhere::NotServing),
            deciding(Without::NotWorking),
            nothing(),
        ),
        (
            AccountAt::NotHeld(Elsewhere::NoneKnown),
            deciding(Without::NoneKnown),
            nothing(),
        ),
        (
            AccountAt::NotHeld(Elsewhere::NeitherHas),
            deciding(Without::NeitherHas),
            nothing(),
        ),
    ] {
        let asking = form(NodePhase::Asking(node()));
        assert_eq!(
            asking.answered(answer),
            Ok((form(phase), work)),
            "{answer:?}"
        );
    }
}

#[test]
fn a_node_is_asked_only_after_it_was_reached_and_once() {
    let (asked, node) = form(NodePhase::Reached(reached_node(NAME)))
        .ask()
        .expect("the node was reached");
    assert_eq!(node, reached_node(NAME));
    assert_eq!(asked, form(NodePhase::Asking(reached_node(NAME))));
    assert_eq!(asked.ask(), Err(Refusal::Busy));
    let open = form(NodePhase::Typing { problem: None });
    assert_eq!(open.ask(), Err(Refusal::Unexpected));
    assert_eq!(
        form(deciding(Without::NoneKnown)).ask(),
        Err(Refusal::Unexpected)
    );
}

#[test]
fn an_answer_is_taken_only_while_the_node_is_asked() {
    for phase in [
        NodePhase::Typing { problem: None },
        NodePhase::Checking,
        NodePhase::Reached(reached_node(NAME)),
        deciding(Without::NotWorking),
        NodePhase::Saving(reached_node(NAME)),
    ] {
        let shown = format!("{phase:?}");
        let answered = form(phase).answered(AccountAt::Held);
        assert_eq!(answered, Err(Refusal::Unexpected), "{shown}");
    }
}

#[test]
fn the_question_saves_with_the_tick_alone_and_cancel_shows_the_node_again() {
    let node = || reached_node(NAME);
    for why in [Without::NotWorking, Without::NoneKnown, Without::NeitherHas] {
        let open = form(deciding(why));
        assert_eq!(open.without(), Some((&node(), why)));
        assert_eq!(
            open.decided(WithoutPress::Used { ticked: false }),
            Err(Refusal::Unexpected)
        );
        assert_eq!(
            open.decided(WithoutPress::Stopped),
            Ok((form(NodePhase::Reached(node())), FormWork::Nothing))
        );
        assert_eq!(
            open.decided(WithoutPress::Used { ticked: true }),
            Ok((form(NodePhase::Saving(node())), FormWork::Save(node())))
        );
    }
}

#[test]
fn the_question_takes_no_press_while_it_is_not_open() {
    for phase in [
        NodePhase::Typing { problem: None },
        NodePhase::Checking,
        NodePhase::Reached(reached_node(NAME)),
        NodePhase::Asking(reached_node(NAME)),
        NodePhase::Saving(reached_node(NAME)),
    ] {
        let form = form(phase);
        assert_eq!(form.without(), None);
        for press in [WithoutPress::Stopped, WithoutPress::Used { ticked: true }] {
            assert_eq!(form.decided(press), Err(Refusal::Unexpected));
        }
    }
}

#[test]
fn no_usable_answer_never_says_that_a_node_does_not_have_the_account() {
    let refused = Verdict::Refuse(NodeRefusal::AccountNotChecked);
    assert_eq!(verdict(AccountAt::NotChecked), refused);
    let words = english();
    let said = format!(
        "{} {}",
        words.plain(UNCHECKED.title),
        words.plain(UNCHECKED.text)
    );
    assert!(!said.contains("does not have"), "{said}");
    assert!(said.contains("did not save the node"), "{said}");
}

#[test]
fn every_state_of_the_node_has_words_of_its_own() {
    let words = english();
    let titles =
        [REFUSED, UNCHECKED, MISSING, CLOSED].map(|said| words.plain(said.title).to_string());
    let reasons = [Without::NotWorking, Without::NoneKnown, Without::NeitherHas]
        .map(|why| words.plain(first_sentence(why)).to_string());
    for all in [&titles[..], &reasons[..]] {
        for (index, one) in all.iter().enumerate() {
            assert!(!all[..index].contains(one), "{one}");
        }
    }
}
