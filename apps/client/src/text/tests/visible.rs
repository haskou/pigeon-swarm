// SPDX-License-Identifier: AGPL-3.0-only
//! The first character of a name that a reader sees.

use crate::text::names::first_visible;

#[test]
fn a_name_with_a_letter_has_its_first_letter() {
    assert_eq!(first_visible("Ada"), Some('A'));
    assert_eq!(first_visible("  \u{202e}\u{200d}ada"), Some('a'));
    assert_eq!(first_visible("a\u{2067}"), Some('a'));
}

#[test]
fn a_name_with_nothing_to_see_has_none() {
    for blank in [
        "",
        " ",
        "\u{2067}",
        "\u{202e}\u{2069}",
        "\u{200b}",
        "\u{200c}",
        "\u{200d}",
        "\u{2060}",
        "\u{feff}",
        "\u{3000}",
        "\u{0007}",
        "\u{061c}\u{200e}\u{200f}",
    ] {
        assert_eq!(first_visible(blank), None, "{blank:?}");
    }
}
