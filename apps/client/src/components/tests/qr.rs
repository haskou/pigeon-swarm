// SPDX-License-Identifier: AGPL-3.0-only
//! The QR tile: the page draws the modules the grid holds, as one picture
//! that loads nothing.

use dioxus::prelude::*;

use crate::components::qr::{QUIET_ZONE, QrTile, path_data};
use crate::model::shell::QrMatrix;
use crate::test_probes::{msg, render};

/// The grid a path draws: the inverse of `path_data`, for a grid of `side`
/// by `side` modules.
fn modules_of(path: &str, side: usize) -> Vec<bool> {
    let mut dark = vec![false; side * side];
    for part in path.split('M').filter(|part| !part.is_empty()) {
        let (start, rest) = part.split_once('h').expect("a box starts with its width");
        let (x, y) = start.split_once(' ').expect("a box starts at x and y");
        let (width, rest) = rest.split_once('v').expect("the width ends at v");
        assert_eq!(rest, format!("1h-{width}z"), "{part}");
        let (x, y, width): (usize, usize, usize) = (
            x.parse().expect("x is a number"),
            y.parse().expect("y is a number"),
            width.parse().expect("the width is a number"),
        );
        for column in x - QUIET_ZONE..x - QUIET_ZONE + width {
            dark[(y - QUIET_ZONE) * side + column] = true;
        }
    }
    dark
}

fn matrix_of(text: &str) -> QrMatrix {
    QrMatrix::of(text).expect("the text fits a code")
}

#[test]
fn the_path_is_one_box_for_each_run_of_dark_modules_in_the_tile_coordinates() {
    let dark = [
        true, false, true, //
        false, true, false, //
        true, true, false,
    ];
    assert_eq!(
        path_data(3, &dark),
        "M4 4h1v1h-1zM6 4h1v1h-1zM5 5h1v1h-1zM4 6h2v1h-2z"
    );
}

#[test]
fn a_grid_with_no_dark_module_has_an_empty_path() {
    assert_eq!(path_data(3, &[false; 9]), "");
}

#[test]
fn the_path_of_a_matrix_draws_every_module_of_it_and_no_other() {
    for text in ["02ab", &"0123456789abcdef".repeat(60)] {
        let matrix = matrix_of(text);
        let path = path_data(matrix.side(), matrix.modules());
        assert_eq!(modules_of(&path, matrix.side()), matrix.modules(), "{text}");
    }
}

#[test]
fn the_tile_is_one_named_picture_of_the_grid_and_the_quiet_zone() {
    let matrix = matrix_of("02ab");
    let side = matrix.side();
    let dark = matrix.modules().to_vec();
    let path = path_data(side, &dark);
    let extent = side + 2 * QUIET_ZONE;
    let html = render(move || {
        rsx! { QrTile { side, dark: dark.clone(), label: msg("Your contact card as a QR code") } }
    });
    assert!(html.starts_with("<svg class=\"qr-tile\" "), "{html}");
    assert!(html.contains("role=\"img\""), "{html}");
    assert!(
        html.contains("aria-label=\"Your contact card as a QR code\""),
        "{html}"
    );
    assert!(
        html.contains(&format!("viewBox=\"0 0 {extent} {extent}\"")),
        "{html}"
    );
    assert!(html.contains("shape-rendering=\"crispEdges\""), "{html}");
    assert!(
        html.contains(&format!(
            "<rect class=\"qr-light\" width=\"{extent}\" height=\"{extent}\"></rect>"
        )),
        "{html}"
    );
    assert!(
        html.ends_with(&format!(
            "<path class=\"qr-dark\" d=\"{path}\"></path></svg>"
        )),
        "{html}"
    );
}

#[test]
fn the_tile_loads_nothing_and_sets_no_style() {
    let matrix = matrix_of("02ab");
    let (side, dark) = (matrix.side(), matrix.modules().to_vec());
    let html = render(move || {
        rsx! { QrTile { side, dark: dark.clone(), label: msg("Your contact card as a QR code") } }
    });
    for forbidden in ["<img", "href", "style=", "src=", "url("] {
        assert!(!html.contains(forbidden), "{forbidden}: {html}");
    }
}
