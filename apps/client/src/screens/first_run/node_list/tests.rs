// SPDX-License-Identifier: AGPL-3.0-only
//! The panel of the saved nodes, over checks the test answers.

use std::rc::Rc;

use dioxus::prelude::*;

use super::{NodeListPanel, SavedNodesHandle, use_node_list};
use crate::port::doubles::PLANTED_NODE_ID;
use crate::port::saved_nodes::doubles::HeldNodes;
use crate::port::saved_nodes::{NodeAnswer, SavedNodes};
use crate::test_probes::{Page, assert_name_shows_text, catalogue, classes_of, has_rule_for};
use crate::text::Language;

/// No place.
const NONE: [usize; 0] = [];

const FIRST: &str = "mynode.example.org:2049";
const SECOND: &str = "node-b.example.net:2049";
const THIRD: &str = "192.0.2.20:4001";

/// The root of a window that shows the panel, before any account is open.
struct Window {
    page: Page,
    nodes: Rc<HeldNodes>,
}

impl Window {
    fn open(names: &[&str]) -> Self {
        Self::open_in(Language::ENGLISH, names)
    }

    fn open_in(language: Language, names: &[&str]) -> Self {
        let nodes = Rc::new(HeldNodes::at(names));
        let mut page = Page::open_in(catalogue().0, language, {
            let nodes = Rc::clone(&nodes);
            move || {
                let port: Rc<dyn SavedNodes> = nodes.clone();
                use_context_provider(|| SavedNodesHandle(port));
                use_node_list(false);
                rsx! {
                    NodeListPanel {}
                }
            }
        });
        // The checks start after the first draw.
        page.redraw();
        Self { page, nodes }
    }

    /// The page after `answers`: the place and the word of each.
    fn after(&mut self, answers: &[(usize, NodeAnswer)]) -> String {
        for (place, answer) in answers {
            self.nodes.answer(*place, *answer);
        }
        self.page.redraw();
        self.page.html()
    }
}

/// The row of the node `name` in `html`.
fn row_of<'a>(html: &'a str, name: &str) -> &'a str {
    html.split("<li ")
        .find(|row| row.contains(name))
        .and_then(|row| row.split("</li>").next())
        .unwrap_or_else(|| panic!("no row of {name}: {html}"))
}

/// The text of `html`, without its tags.
fn text_of(html: &str) -> String {
    html.split('<')
        .map(|part| part.split_once('>').map_or(part, |(_, text)| text))
        .collect()
}

#[test]
fn a_node_is_checking_until_it_answers() {
    let mut window = Window::open(&[FIRST]);

    let html = window.after(&[]);

    let text = text_of(&html);
    assert!(text.contains("Checking each node once."), "{text}");
    assert!(text.contains(FIRST), "{text}");
    assert!(text.contains("Saved ID: …JU5SA"), "{text}");
    assert!(html.contains("chip line"), "{html}");
}

#[test]
fn each_answer_has_its_chip_beside_the_end_of_the_saved_id() {
    let mut window = Window::open(&[FIRST, SECOND, THIRD]);

    let html = window.after(&[
        (0, NodeAnswer::Up),
        (1, NodeAnswer::Down),
        (2, NodeAnswer::WrongId),
    ]);

    for (name, class, chip, icon) in [
        (FIRST, "chip ok", "Answers", false),
        (SECOND, "chip line", "Does not answer", true),
        (THIRD, "chip warn", "Another ID answers", true),
    ] {
        let row = row_of(&html, name);
        let chip_part = row.split(class).nth(1).expect("the chip");
        assert_eq!(chip_part.contains("<svg"), icon, "{row}");
        let end = format!("Saved ID: …JU5SA{chip}");
        assert!(text_of(row).ends_with(&end), "{row}");
    }
    assert!(text_of(&html).contains("Checked once, when Pigeon Swarm started."));
}

#[test]
fn the_note_that_the_person_can_still_unlock_shows_when_no_node_answers() {
    let mut window = Window::open(&[FIRST, SECOND]);
    let one_down = window.after(&[(0, NodeAnswer::Down)]);
    assert!(!one_down.contains("class=\"note"), "{one_down}");

    let html = window.after(&[(1, NodeAnswer::Down)]);
    assert!(html.contains("note info"), "{html}");
    assert!(!html.contains("note-title"), "{html}");
    assert!(
        text_of(&html).contains("No saved node answers. You can still unlock."),
        "{html}"
    );
}

#[test]
fn the_note_about_another_id_comes_with_the_first_such_answer_and_names_no_node() {
    let mut window = Window::open(&[FIRST, SECOND]);

    let html = window.after(&[(1, NodeAnswer::WrongId)]);

    assert!(html.contains("note warn"), "{html}");
    assert!(!html.contains("note-title"), "{html}");
    assert!(
        text_of(&html).contains("Another ID answers at the address of a saved node."),
        "{html}"
    );
    assert_eq!(html.matches(SECOND).count(), 1, "only in its row: {html}");
}

/// The settings file is plain text, so the panel claims nothing about a node
/// but how it answers.
#[test]
fn the_panel_claims_no_proof_no_trust_and_no_node_of_the_account() {
    let english = [
        "verif",
        "prove",
        "trust",
        "your node",
        "you saved",
        "entry node",
        "your account",
    ];
    let spanish = [
        "verific",
        "demostr",
        "confi",
        "tus nodos",
        "que guardaste",
        "nodo de entrada",
        "tu cuenta",
    ];
    for (language, claims) in [(Language::ENGLISH, english), (Language::SPANISH, spanish)] {
        for answer in [
            None,
            Some(NodeAnswer::Up),
            Some(NodeAnswer::Down),
            Some(NodeAnswer::WrongId),
        ] {
            let answers: Vec<_> = answer.map(|answer| (0, answer)).into_iter().collect();
            let html = Window::open_in(language, &[FIRST]).after(&answers);
            let shown = html.to_lowercase();
            for claim in claims {
                assert!(!shown.contains(claim), "{claim}: {html}");
            }
        }
    }
}

#[test]
fn the_panel_is_a_region_named_by_its_title_and_announces_nothing() {
    let html = Window::open(&[FIRST]).after(&[(0, NodeAnswer::WrongId)]);

    assert!(
        html.contains("aria-labelledby=\"signin-nodes-title\""),
        "{html}"
    );
    assert_eq!(html.matches("id=\"signin-nodes-title\"").count(), 1);
    assert!(!html.contains("aria-live"), "{html}");
    assert!(!html.contains("role=\"status\""), "{html}");
    assert_eq!(
        html.matches("<svg").count(),
        html.matches("aria-hidden=\"true\"").count()
    );
}

#[test]
fn no_row_and_no_note_says_which_node_the_account_uses() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for answer in [NodeAnswer::Up, NodeAnswer::Down, NodeAnswer::WrongId] {
            let mut window = Window::open_in(language, &[FIRST, SECOND]);
            let html = window.after(&[(0, answer), (1, answer)]);
            assert_eq!(
                row_of(&html, FIRST).replace(FIRST, ""),
                row_of(&html, SECOND).replace(SECOND, ""),
            );
        }
    }
}

#[test]
fn a_late_answer_changes_its_own_row_only() {
    let mut window = Window::open(&[FIRST, SECOND]);
    let first = window.after(&[(1, NodeAnswer::Up)]);
    assert!(row_of(&first, FIRST).contains("Checking"), "{first}");
    assert!(text_of(&first).contains("Checking each node once."));

    let last = window.after(&[(0, NodeAnswer::Down)]);

    assert_eq!(row_of(&first, SECOND), row_of(&last, SECOND));
    assert!(row_of(&last, FIRST).contains("Does not answer"), "{last}");
}

#[test]
fn settings_with_no_node_show_no_panel_and_ask_nothing() {
    let mut window = Window::open(&[]);

    assert!(!window.after(&[]).contains("signin-nodes"));
    assert_eq!(window.nodes.asked(), NONE);
}

#[test]
fn a_window_that_never_shows_the_panel_asks_nothing() {
    let nodes = Rc::new(HeldNodes::at(&[FIRST]));
    let mut page = Page::open({
        let nodes = Rc::clone(&nodes);
        move || {
            let port: Rc<dyn SavedNodes> = nodes.clone();
            use_context_provider(|| SavedNodesHandle(port));
            use_node_list(false);
            rsx! {}
        }
    });
    page.redraw();

    assert_eq!(nodes.asked(), NONE);
}

#[test]
fn a_name_from_the_file_is_drawn_as_text() {
    for answer in [NodeAnswer::Up, NodeAnswer::WrongId] {
        assert_name_shows_text(|name| Window::open(&[name]).after(&[(0, answer)]));
    }
}

#[test]
fn the_panel_shows_only_the_end_of_an_id() {
    let html = Window::open(&[FIRST]).after(&[(0, NodeAnswer::WrongId)]);

    assert!(!html.contains(PLANTED_NODE_ID), "{html}");
    assert!(html.contains(&PLANTED_NODE_ID[PLANTED_NODE_ID.len() - 5..]));
}

#[test]
fn the_panel_has_no_control() {
    let mut window = Window::open(&[FIRST]);
    let html = window.after(&[(0, NodeAnswer::WrongId)]);

    for tag in ["<button", "<form", "<a ", "<input"] {
        assert!(!html.contains(tag), "{tag}: {html}");
    }
    assert!(window.page.listener_kinds().is_empty());
}

#[test]
fn the_panel_speaks_spanish() {
    let mut window = Window::open_in(Language::SPANISH, &[FIRST]);

    let text = text_of(&window.after(&[(0, NodeAnswer::Down)]));

    assert!(text.contains("Nodos guardados"), "{text}");
    assert!(text.contains("ID guardado: …JU5SA"), "{text}");
    assert!(text.contains("Ningún nodo guardado responde."), "{text}");
}

#[test]
fn every_class_of_the_panel_has_a_rule_in_the_style_sheet() {
    let sheet = include_str!("../../../../assets/app.css");
    let html = Window::open(&[FIRST]).after(&[(0, NodeAnswer::WrongId)]);

    for class in classes_of(&html) {
        assert!(has_rule_for(sheet, &class), "no rule for .{class}");
    }
}
