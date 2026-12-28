// SPDX-License-Identifier: AGPL-3.0-only
//! Every screen of the flow in the test language: long, from right to left,
//! with no English in it. A text that did not go through the layer shows in it
//! as English; a key with no message shows in it as English too.

use super::{Run, every_state, gate, with_node};
use crate::port::doubles::Script;
use crate::screens::first_run::handlers::Control;
use crate::text::Language;
use crate::text::leftovers::{english_left, still_english};
use crate::text::probe;

#[test]
fn every_screen_of_the_flow_shows_no_english_in_the_test_language() {
    let said = probe::catalogue();
    for (name, stage, session) in every_state() {
        let english = Run::at(stage.clone(), session.clone()).page.html();
        let html = Run::in_language(
            stage,
            session,
            Script::all_good(),
            said.clone(),
            Language::PROBE,
        )
        .page
        .html();
        let left = english_left(&html);
        assert!(left.is_empty(), "{name}: {left:?}");
        assert_ne!(
            html, english,
            "{name}: the page is not in the other language"
        );
        assert!(
            html.len() > english.len(),
            "{name}: the texts are not longer"
        );
    }
}

#[test]
fn the_check_for_english_finds_it_in_the_english_flow() {
    // The control of the test above: the same page in English holds English.
    let english = Run::at(gate(), with_node()).page.html();
    assert_ne!(english_left(&english).len(), 0);
}

#[test]
fn the_seed_in_the_test_language_is_spoken_in_it_and_says_so() {
    let mut run = Run::in_language(
        gate(),
        with_node(),
        Script::all_good(),
        probe::catalogue(),
        Language::PROBE,
    );
    assert!(run.press(Control::SeedShow));
    let html = run.page.html();
    assert_eq!(
        html.matches("<li class=\"seed-group\" tabindex=\"0\" lang=\"ar\"")
            .count(),
        16
    );
    let left = english_left(&html);
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_table_with_one_missing_word_is_spoken_in_english_and_says_so() {
    let without = probe::source()
        .lines()
        .filter(|line| !line.starts_with("first-run-spoken-seven"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut run = Run::in_language(
        gate(),
        with_node(),
        Script::all_good(),
        probe::with_source(&without),
        Language::PROBE,
    );
    assert!(run.press(Control::SeedShow));
    let html = run.page.html();
    assert_eq!(
        html.matches("<li class=\"seed-group\" tabindex=\"0\" lang=\"en\"")
            .count(),
        16
    );
    assert!(html.contains("aria-label=\"Group 1: "), "{html}");
}

#[test]
fn every_screen_of_the_flow_shows_no_english_in_spanish() {
    let said = crate::test_probes::catalogue().0;
    for (name, stage, session) in every_state() {
        let english = Run::at(stage.clone(), session.clone()).page.html();
        let html = Run::in_language(
            stage,
            session,
            Script::all_good(),
            said.clone(),
            Language::SPANISH,
        )
        .page
        .html();
        let left = still_english(&html, &english);
        assert!(left.is_empty(), "{name}: {left:?}");
        assert_ne!(
            html, english,
            "{name}: the page is not in the other language"
        );
    }
}

#[test]
fn the_seed_in_spanish_is_spoken_in_spanish_and_says_so() {
    let mut run = Run::in_language(
        gate(),
        with_node(),
        Script::all_good(),
        crate::test_probes::catalogue().0,
        Language::SPANISH,
    );
    assert!(run.press(Control::SeedShow));
    let html = run.page.html();
    assert_eq!(
        html.matches("<li class=\"seed-group\" tabindex=\"0\" lang=\"es\"")
            .count(),
        16
    );
    // The check letter is in its box and is said as such, with the words of the
    // language, and one line says what the letters are for.
    assert_eq!(html.matches("<span class=\"seed-check\">").count(), 16);
    for label in [
        "Grupo 1: a, a, a, a, letra de control: q",
        "Grupo 6: f, f, f, f, letra de control: uve",
        "Grupo 11: k, k, k, k, letra de control: cero",
    ] {
        assert!(
            html.contains(&format!("aria-label=\"{label}\"")),
            "{label} in {html}"
        );
    }
    assert!(
        html.contains(
            "<p class=\"check-letters\">La letra o el dígito del recuadro que sigue a cada grupo es su letra de control. Apúntala también: ayuda a encontrar un error al copiar. La semilla funciona con esas letras o sin ellas.</p>"
        ),
        "{html}"
    );
}
