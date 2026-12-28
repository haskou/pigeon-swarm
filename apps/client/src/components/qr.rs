// SPDX-License-Identifier: AGPL-3.0-only
//! The QR tile: a QR code drawn as one picture of the page.
//!
//! The picture is one `svg` with a light tile and one `path` for the dark
//! modules, so the page holds one element for the whole code and no URL: it
//! loads nothing. The colours are the classes `qr-light` and `qr-dark` of the
//! style sheet, because a code needs the full contrast of print on any theme.
//! The tile leaves the quiet zone of four modules around the code that the QR
//! standard asks for. The picture is named for assistive technology; the text
//! of the card beside it is the alternative.

use dioxus::prelude::*;

use crate::text::Message;

/// The width, in modules, of the empty border the standard asks for.
pub const QUIET_ZONE: usize = 4;

/// The start and the width of each run of dark modules in one row.
fn runs(row: &[bool]) -> Vec<(usize, usize)> {
    let mut start = 0;
    let mut runs = Vec::new();
    for group in row.chunk_by(|left, right| left == right) {
        if group.first() == Some(&true) {
            runs.push((start, group.len()));
        }
        start += group.len();
    }
    runs
}

/// The path of the dark modules of a grid of `side` by `side` modules, `dark`
/// row by row: one closed box for each run of dark modules in a row, in the
/// coordinates of the tile, so the quiet zone is added to every position.
#[must_use]
pub fn path_data(side: usize, dark: &[bool]) -> String {
    dark.chunks(side.max(1))
        .enumerate()
        .flat_map(|(row, modules)| {
            runs(modules).into_iter().map(move |(start, width)| {
                format!(
                    "M{} {}h{width}v1h-{width}z",
                    start + QUIET_ZONE,
                    row + QUIET_ZONE
                )
            })
        })
        .collect()
}

/// The QR code of a grid of `side` by `side` modules, `dark` row by row,
/// named `label` for assistive technology.
#[component]
pub fn QrTile(side: usize, dark: Vec<bool>, label: Message) -> Element {
    let extent = side + 2 * QUIET_ZONE;
    rsx! {
        svg {
            class: "qr-tile",
            role: "img",
            "aria-label": "{label}",
            view_box: "0 0 {extent} {extent}",
            "shape-rendering": "crispEdges",
            rect { class: "qr-light", width: "{extent}", height: "{extent}" }
            path { class: "qr-dark", d: path_data(side, &dark) }
        }
    }
}
