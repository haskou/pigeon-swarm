// SPDX-License-Identifier: AGPL-3.0-only
//! What the tests of the two roots read of the boxes with a Copy button.

use crate::port::first_run::NodeId;

/// The answer that says the ID was copied, and the one that says it was not,
/// in English and in Spanish.
pub(crate) const COPIED: [&str; 2] = ["Copied", "Copiado"];
pub(crate) const NOT_COPIED: [&str; 2] = [
    "Not copied. Select the whole ID and copy it with the keyboard.",
    "No se ha copiado. Selecciona el ID completo y cópialo con el teclado.",
];

/// One box with a button, as the page draws it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CopyRow {
    /// The label over the box.
    pub(crate) label: String,
    /// The code on screen.
    pub(crate) shown: String,
    /// The label of the button.
    pub(crate) button: String,
    /// The spoken name of the button.
    pub(crate) spoken: String,
    /// The form the button submits.
    pub(crate) form: String,
    /// The answer line under the box.
    pub(crate) line: String,
}

/// The text of `html` between `open` and the next `close` after it.
#[track_caller]
fn between<'a>(html: &'a str, open: &str, close: &str) -> &'a str {
    html.split_once(open)
        .and_then(|(_, rest)| rest.split_once(close))
        .unwrap_or_else(|| panic!("no {open} in {html}"))
        .0
}

/// Every box with a button that `html` shows, in order. Each is a box of a
/// whole code with a neutral button that never takes the focus by itself.
#[track_caller]
pub(crate) fn rows(html: &str) -> Vec<CopyRow> {
    html.split("<div class=\"code-box\">")
        .skip(1)
        .filter_map(|code_box| code_box.split_once("<div class=\"code-row\">"))
        .map(|(head, row)| {
            assert!(row.starts_with("<div class=\"code-value whole\""), "{row}");
            let tag = between(row, "<button ", ">");
            assert!(tag.contains("class=\"button neutral small\""), "{tag}");
            assert!(!tag.contains("autofocus"), "{tag}");
            CopyRow {
                label: between(head, "<span class=\"code-label\">", "</span>").to_owned(),
                shown: between(row, "<span aria-hidden=\"true\">", "</span>").to_owned(),
                button: between(&row[row.find("<button ").unwrap_or(0)..], ">", "</button>")
                    .to_owned(),
                spoken: between(tag, "aria-label=\"", "\"").to_owned(),
                form: between(tag, "form=\"", "\"").to_owned(),
                line: between(row, "<p class=\"code-help\" role=\"status\">", "</p>").to_owned(),
            }
        })
        .collect()
}

/// Checks that every Copy control of `html` stands beside one of `ids`, shown
/// whole, and that each whole ID has one, with a status region for its line and
/// none under any other code. Gives how many there are.
#[track_caller]
pub(crate) fn assert_only_beside(html: &str, ids: &[&str]) -> usize {
    let rows = rows(html);
    let known: Vec<String> = ids
        .iter()
        .map(|id| NodeId::new((*id).to_owned()).grouped())
        .collect();
    for row in &rows {
        assert!(known.contains(&row.shown), "{row:?}");
        assert!(
            html.contains(&format!("<form id=\"{}\"", row.form)),
            "{html}"
        );
    }
    assert_eq!(html.matches(">Copy</button>").count(), rows.len(), "{html}");
    let whole: usize = known
        .iter()
        .map(|id| html.matches(id.as_str()).count())
        .sum();
    assert_eq!(whole, rows.len(), "{html}");
    let lines = html
        .matches("<p class=\"code-help\" role=\"status\">")
        .count();
    assert_eq!(lines, rows.len(), "{html}");
    rows.len()
}
