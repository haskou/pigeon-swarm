// SPDX-License-Identifier: AGPL-3.0-only
//! The dialogs of the flow in a page: the root knows which states hold the
//! screen, the layer behind is inert, and the safe action asks for the focus.

use dioxus::core::{AttributeValue, ElementId, Mutation};
use dioxus::html::input_data::keyboard_types::Key;

use super::{Run, check, every_state, gate, with_node};
use crate::model::first_run::{GivingUp, MismatchStep, Restore, SeedGate, SeedShown, Stage};
use crate::screens::first_run::handlers::Control;
use crate::test_probes::{asking_in_dialog, key_press};

#[test]
fn a_dialog_is_drawn_exactly_where_the_flow_says_one_is_open() {
    // `dialog_open` tells the root which states hold the screen. The views draw
    // a dialog from the same fields; the two must not drift.
    for (name, stage, session) in every_state() {
        let asked = super::super::dialog_open(&stage);
        let run = Run::at(stage, session);
        let html = run.html();
        assert_eq!(html.contains("role=\"dialog\""), asked, "{name}");
        // The layer behind is inert exactly while the dialog is open.
        assert_eq!(html.contains("inert=\"true\""), asked, "{name}");
    }
}

#[test]
fn each_dialog_of_the_flow_asks_for_the_focus_on_its_safe_action_only() {
    let mut seen = 0;
    for (name, stage, session) in every_state() {
        if !super::super::dialog_open(&stage) {
            continue;
        }
        // The answers of a question that opened this moment wait for a while.
        let waits = matches!(
            &stage,
            Stage::Restore(Restore::GiveUp(GivingUp::Asking { question, .. })) if question.waiting
        );
        let html = Run::at(stage, session).html();
        // A screen with the Escape scope asks for the focus on its wrapper
        // before the dialog; the count is of the dialog and what follows it.
        let from = html.find("role=\"dialog\"").expect("a dialog");
        assert_eq!(
            html[from..].matches("autofocus=true").count(),
            1,
            "{name}: {html}"
        );
        let (asking, closes) = asking_in_dialog(&html);
        assert_eq!(closes, !waits, "{name}: {asking}");
        seen += 1;
    }
    assert!(seen >= 5, "the walk met only {seen} dialogs");
}

#[test]
fn no_state_of_the_flow_writes_inert_as_false() {
    // The page script writes a boolean `false` as the text `false`, which is
    // an inert element: every gate card would take no press (see the same check
    // for the shell).
    for (name, stage, session) in every_state() {
        let mut run = Run::at(stage.clone(), session);
        assert_eq!(run.page.inert_set_to_false(), 0, "{name}");
        if super::super::dialog_open(&stage) {
            run.page.send_last("keydown", key_press(Key::Escape));
            assert_eq!(run.page.inert_set_to_false(), 0, "{name} after the close");
        }
    }
}

#[test]
fn escape_takes_the_safe_answer_of_each_dialog_and_no_other_key_does() {
    for (name, stage, session) in every_state() {
        if !super::super::dialog_open(&stage) {
            continue;
        }
        let mut run = Run::at(stage, session);
        for other in [Key::Enter, Key::Character("y".to_owned()), Key::Tab] {
            run.page.send_last("keydown", key_press(other));
            assert!(super::super::dialog_open(&run.stage()), "{name}");
        }
        run.page.send_last("keydown", key_press(Key::Escape));
        assert!(
            !super::super::dialog_open(&run.stage()),
            "{name}: {:?}",
            run.stage()
        );
    }
}

/// `true` for a state whose screen has a cancel control that Escape presses
/// while no question is open: the seed gate, the shown seed, the check of the
/// notes and the group that did not match.
fn has_the_escape_scope(stage: &Stage) -> bool {
    match stage {
        Stage::SeedGate(SeedGate::Idle { .. })
        | Stage::SeedShown(SeedShown::Shown { .. })
        | Stage::Mismatch(MismatchStep::Shown) => true,
        Stage::CheckNotes(notes) => !notes.asked,
        Stage::SeedGate(SeedGate::CancelAsked { .. })
        | Stage::SeedShown(SeedShown::CancelAsked { .. })
        | Stage::Mismatch(MismatchStep::CancelAsked)
        | Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_)
        | Stage::Unlock(_) => false,
    }
}

#[test]
fn escape_opens_the_cancel_question_on_each_screen_that_has_the_scope_and_no_other_key_does() {
    let mut seen = 0;
    for (name, stage, session) in every_state() {
        if !has_the_escape_scope(&stage) {
            continue;
        }
        seen += 1;
        let mut run = Run::at(stage.clone(), session);
        assert_eq!(run.page.listener_count("keydown"), 1, "{name}");
        for other in [Key::Enter, Key::Tab, Key::Character("y".to_owned())] {
            run.page.send("keydown", 0, key_press(other.clone()));
            assert_eq!(run.stage(), stage, "{name}: {other:?}");
        }
        run.page.send("keydown", 0, key_press(Key::Escape));
        assert!(
            super::super::dialog_open(&run.stage()),
            "{name}: {:?}",
            run.stage()
        );
        assert!(run.html().contains("role=\"dialog\""), "{name}");
    }
    assert!(seen >= 5, "the walk met only {seen} screens with the scope");
}

#[test]
fn one_escape_with_the_question_open_keeps_the_setup_going_once() {
    for (name, stage, session) in every_state() {
        if !has_the_escape_scope(&stage) {
            continue;
        }
        let mut run = Run::at(stage.clone(), session);
        run.page.send("keydown", 0, key_press(Key::Escape));
        assert!(super::super::dialog_open(&run.stage()), "{name}");
        let asked = run.stage();
        // The scope is still in the page under the question and stays silent:
        // an Escape sent to it changes nothing. The question's own listener
        // answers: Keep going, once, and never Stop.
        run.page.send("keydown", 0, key_press(Key::Escape));
        assert_eq!(
            run.stage(),
            asked,
            "{name}: the scope answered under the question"
        );
        run.page.send_last("keydown", key_press(Key::Escape));
        // The screen itself again: not the welcome that a stop leads to, and
        // not the question a second time.
        assert_eq!(run.stage(), stage, "{name}");
    }
}

/// The Escape scope while it asks for the focus.
const ASKING_SCOPE: &str = "<div class=\"escape-scope\" tabindex=\"-1\" autofocus=true>";

/// The writes of `autofocus` in `edits`: the element, and whether it asks.
fn autofocus_writes(edits: &[Mutation]) -> Vec<(ElementId, bool)> {
    edits
        .iter()
        .filter_map(|edit| match edit {
            Mutation::SetAttribute {
                name: "autofocus",
                value: AttributeValue::Bool(asks),
                id,
                ..
            } => Some((*id, *asks)),
            _ => None,
        })
        .collect()
}

#[test]
fn the_check_of_the_notes_takes_the_focus_back_and_keeps_its_form_when_the_question_closes() {
    // The screen has no button that opens the question, so the element that
    // hears Escape asks again. The form is the same element, so the characters
    // typed in its field stay.
    let mut run = Run::at(check(), with_node());
    let form = run.page.element(Control::CheckSubmit.form());
    assert!(run.html().contains(ASKING_SCOPE), "{}", run.html());
    run.page.send("keydown", 0, key_press(Key::Escape));
    let html = run.html();
    assert!(!html.contains(ASKING_SCOPE), "{html}");
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");
    let gone: Vec<ElementId> = autofocus_writes(run.page.last_changes())
        .into_iter()
        .filter_map(|(id, asks)| (!asks).then_some(id))
        .collect();
    run.page.send_last("keydown", key_press(Key::Escape));
    assert!(run.html().contains(ASKING_SCOPE), "{}", run.html());
    let edits = run.page.last_changes();
    let [(scope, true)] = autofocus_writes(edits)[..] else {
        panic!("one element asks again: {edits:?}");
    };
    assert!(gone.contains(&scope), "the same element: {gone:?}");
    assert!(
        !edits
            .iter()
            .any(|edit| matches!(edit, Mutation::LoadTemplate { .. })),
        "nothing is inserted again: {edits:?}"
    );
    assert_eq!(run.page.element(Control::CheckSubmit.form()), form);
}

#[test]
fn a_screen_whose_button_opens_the_question_gives_the_focus_back_to_that_button() {
    // Its scope never stops asking, so it is not new when the question closes
    // and does not win over the button, which stands after it.
    let shown = Run::with_seed_shown(with_node());
    let screens = [
        Run::at(gate(), with_node()),
        Run::at(Stage::Mismatch(MismatchStep::Shown), with_node()),
        shown,
    ];
    for mut run in screens {
        let name = format!("{:?}", run.stage());
        run.page.send_last("keydown", key_press(Key::Escape));
        assert!(super::super::dialog_open(&run.stage()), "{name}");
        assert!(run.html().contains(ASKING_SCOPE), "{name}");
        run.page.send_last("keydown", key_press(Key::Escape));
        assert!(!super::super::dialog_open(&run.stage()), "{name}");
        run.page.redraw();
        let html = run.html();
        let (_, screen) = html.split_once(ASKING_SCOPE).expect("the scope asks");
        let asking: Vec<&str> = screen
            .split('<')
            .filter(|tag| tag.contains("autofocus=true"))
            .collect();
        assert_eq!(asking.len(), 1, "{name}: {asking:?}");
        assert!(asking[0].starts_with("button "), "{name}: {asking:?}");
    }
}

#[test]
fn a_press_of_cancel_setup_opens_the_same_question_as_escape() {
    // The visible button and the key press the same control.
    for (stage, control) in [
        (gate(), Control::SeedGateCancel),
        (
            Stage::Mismatch(MismatchStep::Shown),
            Control::MismatchCancel,
        ),
    ] {
        let mut by_key = Run::at(stage.clone(), with_node());
        by_key.page.send("keydown", 0, key_press(Key::Escape));
        let mut by_button = Run::at(stage, with_node());
        assert!(by_button.press(control));
        assert_eq!(by_key.stage(), by_button.stage());
    }
}

#[test]
fn only_the_screens_with_the_scope_and_the_dialogs_listen_for_a_key() {
    // The protect, unlock, names and every other bare screen keep to the closed
    // list of copy, cut, submit and toggle.
    for (name, stage, session) in every_state() {
        let run = Run::at(stage.clone(), session);
        let expected = usize::from(has_the_escape_scope(&stage))
            + 2 * usize::from(
                super::super::dialog_open(&stage) && has_the_scope_under_the_question(&stage),
            )
            + usize::from(
                super::super::dialog_open(&stage) && !has_the_scope_under_the_question(&stage),
            );
        assert_eq!(run.page.listener_count("keydown"), expected, "{name}");
    }
}

/// `true` for a question that is open over a screen that has the scope.
const fn has_the_scope_under_the_question(stage: &Stage) -> bool {
    match stage {
        Stage::SeedGate(SeedGate::CancelAsked { .. })
        | Stage::SeedShown(SeedShown::CancelAsked { .. })
        | Stage::Mismatch(MismatchStep::CancelAsked) => true,
        Stage::CheckNotes(notes) => notes.asked,
        Stage::Protect(_)
        | Stage::Finishing(_)
        | Stage::SeedGate(SeedGate::Idle { .. })
        | Stage::SeedShown(SeedShown::Shown { .. })
        | Stage::Mismatch(MismatchStep::Shown)
        | Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_)
        | Stage::Unlock(_) => false,
    }
}
