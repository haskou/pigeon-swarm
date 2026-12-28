// SPDX-License-Identifier: AGPL-3.0-only
//! The Copy buttons of the Nodes page: on the form that reached a node (ND-04),
//! on the saved ID and the one that answered (ND-05d), and in the question
//! about the new node (ND-05g).

use std::rc::Rc;

use dioxus::prelude::*;
use pigeon_platform::utc_offset::UtcOffset;

use super::nodes::{OTHER, at_question, at_reached, at_two_ids, inside_inert};
use super::{Run, changed, held};
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::model::shell::{Op, Shell};
use crate::port::chat::ChatBackend;
use crate::port::doubles::PLANTED_NODE_ID;
use crate::port::doubles::chat::ChatDouble;
use crate::port::doubles::pasteboard::PasteboardDouble;
use crate::port::first_run::{NodeId, Tier};
use crate::port::public_copy::{NotCopied, PublicCopy, PublicPasteboard};
use crate::screens::node_copy::PasteboardHandle;
use crate::screens::node_copy::tests::{COPIED, CopyRow, NOT_COPIED, assert_only_beside, rows};
use crate::screens::shell::handlers::{QuestionPress, ShellControl};
use crate::screens::shell::{ChatHandle, OffsetHandle, ShellView};
use crate::test_probes::Page;
use crate::text::Language;

/// The ID of the node that the form of the tests reached.
const REACHED: &str = "12D3KooWAnotherNodeOfATest";

/// The shell at `start` in `language`, over the pasteboard `copies`.
fn page(start: Shell, language: Language, copies: &Rc<PasteboardDouble>) -> Page {
    let chat = Rc::new(ChatDouble::new(held()));
    let copies = Rc::clone(copies);
    let mut page = Page::open_in(crate::test_probes::catalogue().0, language, move || {
        let port: Rc<dyn ChatBackend> = chat.clone();
        use_context_provider(|| ChatHandle(port));
        use_context_provider(|| OffsetHandle::fixed(UtcOffset::UTC));
        let pasteboard: Rc<dyn PublicPasteboard> = copies.clone();
        use_context_provider(|| PasteboardHandle(pasteboard));
        let shell = use_signal(|| start.clone());
        rsx! {
            ShellView { shell, tier: Some(Tier::SystemLogin) }
        }
    });
    page.redraw();
    page
}

/// Each frame with each answer under each of its boxes.
pub(super) fn answered() -> Vec<(String, Shell)> {
    let mut states = Vec::new();
    for (name, shell, boxes) in frames() {
        for shown in &boxes {
            for answer in [Ok(()), Err(NotCopied)] {
                let id = NodeId::new(shown.id.to_owned());
                let copy = NodeCopy::pressed(shown.place, id, Op::new(0));
                let shell = changed(shell.clone(), |shell| {
                    shell.node_copy = copy.answered(Op::new(0), answer);
                });
                states.push((format!("{name} {:?} {answer:?}", shown.place), shell));
            }
        }
    }
    states
}

/// One box of a frame.
struct Shown {
    place: NodeBox,
    id: &'static str,
    /// The label over it, in English and in Spanish.
    label: [&'static str; 2],
    /// The spoken name of its button, in English and in Spanish.
    spoken: [&'static str; 2],
}

/// The frames of the page that show a whole ID, each with its boxes in order.
fn frames() -> [(&'static str, Shell, Vec<Shown>); 3] {
    let saved = |place| Shown {
        place,
        id: PLANTED_NODE_ID,
        label: ["Saved node ID", "ID del nodo guardado"],
        spoken: ["Copy saved node ID", "Copiar ID del nodo guardado"],
    };
    [
        (
            "ND-04",
            at_reached(),
            vec![Shown {
                place: NodeBox::Reached,
                id: REACHED,
                label: ["Node ID", "ID del nodo"],
                spoken: ["Copy node ID", "Copiar ID del nodo"],
            }],
        ),
        (
            "ND-05d",
            at_two_ids(),
            vec![
                saved(NodeBox::Saved),
                Shown {
                    place: NodeBox::Answered,
                    id: OTHER,
                    label: ["Node ID that answered", "ID del nodo que respondió"],
                    spoken: [
                        "Copy node ID that answered",
                        "Copiar ID del nodo que respondió",
                    ],
                },
            ],
        ),
        (
            "ND-05g",
            at_question(),
            vec![
                saved(NodeBox::QuestionSaved),
                Shown {
                    place: NodeBox::QuestionNew,
                    id: OTHER,
                    label: ["New node ID", "ID del nodo nuevo"],
                    spoken: ["Copy new node ID", "Copiar ID del nodo nuevo"],
                },
            ],
        ),
    ]
}

/// The form of the Copy button of `place`.
fn form(place: NodeBox) -> &'static str {
    ShellControl::NodeIdCopy(place).form().expect("a form")
}

/// The rows of `page` whose form belongs to `boxes`. The question lies over the
/// page, whose own boxes are drawn too.
fn rows_of(page: &Page, boxes: &[Shown]) -> Vec<CopyRow> {
    rows(&page.html())
        .into_iter()
        .filter(|row| boxes.iter().any(|shown| form(shown.place) == row.form))
        .collect()
}

#[test]
fn the_copy_control_is_drawn_only_beside_a_node_id() {
    let known = [PLANTED_NODE_ID, OTHER, REACHED];
    let (mut drawn, mut other_codes) = (0, 0);
    for (name, shell) in super::language::every_state() {
        let html = Run::at(shell).html();
        let here = assert_only_beside(&html, &known);
        assert!(here == 0 || name.starts_with("nodes "), "{name}");
        drawn += here;
        other_codes += html.matches("class=\"code-box\"").count() - here;
    }
    // The list and the question over it, the same while the node is asked, the
    // list behind the question that follows, and the form reached, asked, under
    // its three questions and saving.
    assert_eq!(drawn, 18);
    // The account number is a code with no region under it.
    assert!(other_codes > 0);
}

#[test]
fn each_button_copies_its_id_and_says_both_answers_under_its_box_alone() {
    let languages = [Language::ENGLISH, Language::SPANISH];
    for (at, language) in languages.into_iter().enumerate() {
        for (name, shell, boxes) in frames() {
            for (pressed, shown) in boxes.iter().enumerate() {
                let copies = Rc::new(PasteboardDouble::default());
                let mut page = page(shell.clone(), language, &copies);
                let drawn = rows_of(&page, &boxes);
                assert_eq!(drawn.len(), boxes.len(), "{name}");
                let row = &drawn[pressed];
                let id = NodeId::new(shown.id.to_owned());
                assert_eq!(row.form, form(shown.place), "{name}");
                assert_eq!(row.label, shown.label[at], "{name}");
                assert_eq!(row.shown, id.grouped(), "{name}");
                assert_eq!(row.spoken, shown.spoken[at], "{name}");
                assert_eq!(row.button, ["Copy", "Copiar"][at], "{name}");
                for (answer, said) in [(Ok(()), COPIED[at]), (Err(NotCopied), NOT_COPIED[at])] {
                    assert!(page.submit(form(shown.place), &[]), "{name}");
                    let lines = |page: &Page| -> Vec<String> {
                        rows(&page.html()).into_iter().map(|row| row.line).collect()
                    };
                    assert!(lines(&page).iter().all(String::is_empty), "{name}");
                    copies.answer(answer);
                    page.redraw();
                    // One line on the whole page, under the box that was pressed.
                    assert_eq!(rows_of(&page, &boxes)[pressed].line, said, "{name}");
                    let said_lines = lines(&page).iter().filter(|line| !line.is_empty()).count();
                    assert_eq!(said_lines, 1, "{name}");
                }
                let value = PublicCopy::NodeId(id);
                assert_eq!(copies.copied(), vec![value; 2], "{name}");
            }
        }
    }
}

#[test]
fn a_press_ends_the_line_of_every_box_until_its_own_answer_comes() {
    for (name, shell, boxes) in frames() {
        for (first, second) in (0..boxes.len()).flat_map(|a| (0..boxes.len()).map(move |b| (a, b)))
        {
            let copies = Rc::new(PasteboardDouble::default());
            let mut page = page(shell.clone(), Language::ENGLISH, &copies);
            let lines = |page: &Page| -> Vec<String> {
                let rows = rows_of(page, &boxes);
                rows.into_iter().map(|row| row.line).collect()
            };
            page.submit(form(boxes[first].place), &[]);
            copies.answer(Ok(()));
            page.redraw();
            assert_eq!(lines(&page)[first], COPIED[0], "{name}");
            page.submit(form(boxes[second].place), &[]);
            assert!(lines(&page).iter().all(String::is_empty), "{name}");
            copies.answer(Ok(()));
            page.redraw();
            let mut expected = vec![String::new(); boxes.len()];
            expected[second] = COPIED[0].to_owned();
            assert_eq!(lines(&page), expected, "{name}");
        }
    }
}

#[test]
fn the_buttons_of_the_question_can_be_pressed_and_keep_has_the_focus() {
    let copies = Rc::new(PasteboardDouble::default());
    let mut page = page(at_question(), Language::ENGLISH, &copies);
    let before = page.html();
    page.submit(form(NodeBox::QuestionNew), &[]);
    copies.answer(Ok(()));
    page.redraw();
    let html = page.html();
    for place in [NodeBox::QuestionSaved, NodeBox::QuestionNew] {
        let button = html
            .find(&format!("form=\"{}\"", form(place)))
            .expect("the button");
        assert!(!inside_inert(&html, button), "{html}");
        let owner = html
            .find(&format!("<form id=\"{}\"", form(place)))
            .expect("its form");
        assert!(!inside_inert(&html, owner), "{html}");
    }
    // Only the answer line is new. The question is as it was: open, nothing of
    // it being saved, the safe answer first.
    assert_eq!(html.replacen(">Copied</p>", "></p>", 1), before);
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");
    assert!(html.contains("Keep the saved ID"), "{html}");
}

#[test]
fn an_answer_that_comes_after_the_question_was_closed_draws_nothing() {
    let copies = Rc::new(PasteboardDouble::default());
    let mut page = page(at_question(), Language::ENGLISH, &copies);
    page.submit(form(NodeBox::QuestionNew), &[]);
    page.submit(
        ShellControl::NodeQuestion(QuestionPress::KeepSaved)
            .form()
            .expect("a form"),
        &[],
    );
    copies.answer(Ok(()));
    page.redraw();
    let html = page.html();
    assert!(rows(&html).iter().all(|row| row.line.is_empty()), "{html}");
}
