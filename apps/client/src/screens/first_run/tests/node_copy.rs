// SPDX-License-Identifier: AGPL-3.0-only
//! The Copy button of a node that was reached, on the node step (CA-04b) and on
//! the retry after a publication that failed.

use std::rc::Rc;

use dioxus::prelude::*;

use super::{NODE, Run, every_state, node_form, node_reached, with_node};
use crate::model::first_run::{Finishing, FirstRun, NodePhase, Restore, Session, Stage};
use crate::port::doubles::pasteboard::PasteboardDouble;
use crate::port::doubles::{PLANTED_NODE_ID, ScriptedBackend, reached_node};
use crate::port::first_run::{FirstRunBackend, NodeId, PublishFault};
use crate::port::public_copy::{NotCopied, PublicCopy, PublicPasteboard};
use crate::screens::first_run::handlers::Control;
use crate::screens::first_run::{BackendHandle, FirstRunFlow};
use crate::screens::node_copy::PasteboardHandle;
use crate::screens::node_copy::tests::{COPIED, NOT_COPIED, assert_only_beside, rows};
use crate::test_probes::{Page, Region, regions_of};
use crate::text::Language;

/// The flow at `stage` in `language`, over the pasteboard `copies`.
fn page(stage: Stage, language: Language, copies: &Rc<PasteboardDouble>) -> Page {
    let start = FirstRun::at(stage, Session::new());
    let backend = Rc::new(ScriptedBackend::all_good());
    Page::open_in(crate::test_probes::catalogue().0, language, {
        let copies = Rc::clone(copies);
        move || {
            let handle: Rc<dyn FirstRunBackend> = backend.clone();
            use_context_provider(|| BackendHandle(handle));
            let pasteboard: Rc<dyn PublicPasteboard> = copies.clone();
            use_context_provider(|| PasteboardHandle(pasteboard));
            let model = use_signal(|| start.clone());
            rsx! {
                FirstRunFlow { model }
            }
        }
    })
}

/// The two screens that show the whole ID of a node.
fn screens() -> [Stage; 2] {
    [
        node_reached(NODE),
        Stage::Finishing(Finishing::NodeFault {
            fault: PublishFault::Unreachable,
            form: node_form(NODE, NodePhase::Reached(reached_node(NODE))),
        }),
    ]
}

/// The answer line under the box of `page`, the one status region there.
#[track_caller]
fn line(page: &Page) -> String {
    let html = page.html();
    assert_eq!(html.matches("role=\"status\"").count(), 1, "{html}");
    let rows = rows(&html);
    let [row] = &rows[..] else {
        panic!("{rows:?}");
    };
    row.line.clone()
}

#[test]
fn the_copy_control_is_drawn_only_beside_a_node_id() {
    let (mut drawn, mut other_codes) = (0, 0);
    for (name, stage, session) in every_state() {
        let html = Run::at(stage, session).html();
        let here = assert_only_beside(&html, &[PLANTED_NODE_ID]);
        assert!(here <= 1, "{name}");
        drawn += here;
        other_codes += html.matches("class=\"code-box\"").count() - here;
    }
    assert!(drawn >= 3, "{drawn}");
    // The account number at the end is a code with no region under it.
    assert!(other_codes > 0);
    // The screen that shows the seed has none.
    let seed = Run::with_seed_shown(with_node()).html();
    assert_eq!(assert_only_beside(&seed, &[PLANTED_NODE_ID]), 0);
}

#[test]
fn a_press_copies_the_whole_id_and_says_both_answers_in_both_languages() {
    let languages = [Language::ENGLISH, Language::SPANISH];
    let names = [
        ["Node ID", "Copy", "Copy node ID"],
        ["ID del nodo", "Copiar", "Copiar ID del nodo"],
    ];
    let id = NodeId::new(PLANTED_NODE_ID.to_owned());
    for (at, language) in languages.into_iter().enumerate() {
        for stage in screens() {
            let copies = Rc::new(PasteboardDouble::default());
            let mut page = page(stage, language, &copies);
            let html = page.html();
            let [row] = &rows(&html)[..] else {
                panic!("{html}");
            };
            assert_eq!([&row.label, &row.button, &row.spoken], names[at]);
            assert_eq!(row.shown, id.grouped());
            assert_eq!(row.form, Control::NodeIdCopy.form());
            assert_eq!(row.line, "");
            for (answer, said) in [(Ok(()), COPIED[at]), (Err(NotCopied), NOT_COPIED[at])] {
                assert!(page.submit(Control::NodeIdCopy.form(), &[]));
                // The old line is gone, and nothing is said before the answer.
                assert_eq!(line(&page), "");
                copies.answer(answer);
                page.redraw();
                assert_eq!(line(&page), said);
            }
            // The whole ID, with no space, and nothing besides it.
            let value = PublicCopy::NodeId(id.clone());
            assert_eq!(copies.copied(), vec![value; 2]);
        }
    }
}

#[test]
fn an_answer_that_comes_after_the_page_was_left_draws_nothing() {
    let copies = Rc::new(PasteboardDouble::default());
    let mut page = page(node_reached(NODE), Language::ENGLISH, &copies);
    page.submit(Control::NodeIdCopy.form(), &[]);
    page.submit(Control::NodeBack.form(), &[]);
    copies.answer(Ok(()));
    page.redraw();
    assert!(!page.html().contains(COPIED[0]), "{}", page.html());
}

#[test]
fn a_window_without_a_pasteboard_says_that_nothing_was_copied() {
    let mut run = Run::at(node_reached(NODE), Session::new());
    assert!(run.press(Control::NodeIdCopy));
    assert_eq!(line(&run.page), NOT_COPIED[0]);
}

#[test]
fn only_the_unlock_the_restore_the_names_and_the_box_of_a_node_have_a_status_region() {
    let (mut gates, mut restores, mut names, mut boxes) = (0, 0, 0, 0);
    for (name, stage, session) in every_state() {
        // The way out of a restore asks no node before the person deletes.
        let gives_up = matches!(stage, Stage::Restore(Restore::GiveUp(_)));
        let restore = matches!(stage, Stage::Restore(_)) && !gives_up;
        let on_the_names = matches!(stage, Stage::Names(_));
        let html = Run::at(stage, session).html();
        let regions = regions_of(&html);
        assert!(regions.window.is_empty(), "{name}: {html}");
        let kinds: Vec<Region> = regions.others.iter().map(|(kind, _)| *kind).collect();
        if html.contains(" id=\"unlock-status\"") {
            gates += 1;
            assert_eq!(kinds, [Region::Unlock], "{name}: {html}");
            assert!(regions.copy_lines.is_empty(), "{name}: {html}");
        } else if restore {
            restores += 1;
            assert_eq!(kinds, [Region::Doing], "{name}: {html}");
            assert!(regions.copy_lines.is_empty(), "{name}: {html}");
        } else if on_the_names {
            names += 1;
            assert_eq!(kinds, [Region::Doing], "{name}: {html}");
            assert!(regions.copy_lines.is_empty(), "{name}: {html}");
        } else {
            assert!(kinds.is_empty(), "{name}: {html}");
            // One line under each box with a Copy button, and it is empty.
            let lines = vec![""; html.matches("class=\"code-row\"").count()];
            assert_eq!(regions.copy_lines, lines, "{name}: {html}");
            boxes += lines.len();
        }
    }
    assert!(
        gates > 0 && restores > 0 && names > 0 && boxes > 0,
        "{gates} {restores} {names} {boxes}"
    );
}
