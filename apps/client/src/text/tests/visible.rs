// SPDX-License-Identifier: AGPL-3.0-only
//! The first character of a name that a reader sees, and how much of the name
//! and of the first message of a stranger is drawn.

use crate::text::names::{
    FIRST_LINE_CHARACTERS, STRANGER_NAME_CHARACTERS, cut_line, cut_name, first_visible,
};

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
        "\u{2800}",
        "\u{00ad}",
        "\u{3164}\u{fe0f}",
        "\u{061c}\u{200e}\u{200f}",
    ] {
        assert_eq!(first_visible(blank), None, "{blank:?}");
    }
}

#[test]
fn the_name_of_a_stranger_is_drawn_whole_up_to_its_limit() {
    let whole = "é".repeat(STRANGER_NAME_CHARACTERS);
    assert_eq!(cut_name(&whole), whole);
    assert_eq!(cut_name("Marta."), "Marta.");
}

#[test]
fn a_longer_name_of_a_stranger_is_cut_and_ends_in_one_ellipsis() {
    let long = "é".repeat(STRANGER_NAME_CHARACTERS + 1);
    let cut = cut_name(&long);
    assert_eq!(cut.chars().count(), STRANGER_NAME_CHARACTERS);
    assert!(cut.ends_with("é…"), "{cut}");
    // No space and no punctuation before the ellipsis.
    let sentence = format!("{}., !{}", "a".repeat(27), "b".repeat(40));
    assert_eq!(cut_name(&sentence), format!("{}…", "a".repeat(27)));
}

#[test]
fn direction_controls_leave_the_name_of_a_stranger_before_it_is_counted() {
    let hidden = "\u{202e}".repeat(200);
    assert_eq!(cut_name(&format!("{hidden}Marta{hidden}")), "Marta");
}

#[test]
fn characters_that_draw_nothing_do_not_push_the_name_of_a_stranger_out() {
    for hidden in ["\u{200b}", "\u{2060}", "\u{00ad}"] {
        let name = format!("{}Ada", hidden.repeat(STRANGER_NAME_CHARACTERS - 1));
        assert_eq!(cut_name(&name), name, "{hidden:?}");
    }
    // A space takes room, so it counts.
    let spaced = format!("{}Ada", "\u{3000}".repeat(STRANGER_NAME_CHARACTERS));
    assert!(!cut_name(&spaced).contains("Ada"));
}

#[test]
fn the_first_line_of_a_message_is_one_short_line() {
    let line = |text: &str| cut_line(text).expect("the text draws something");
    assert_eq!(line("Hi\n\nthere\u{2028}you\r\n"), "Hi there you");
    let whole = "a".repeat(FIRST_LINE_CHARACTERS);
    assert_eq!(line(&whole), whole);
    let cut = line(&"a".repeat(FIRST_LINE_CHARACTERS + 1));
    assert_eq!(cut.chars().count(), FIRST_LINE_CHARACTERS);
    assert!(cut.ends_with("a…"), "{cut}");
    // The longest message there is makes a short line too.
    let long = line(&format!("x{}", "\n".repeat(65_000)));
    assert_eq!(long, "x");
    let hidden = line(&format!("x{}y", "\u{200b}".repeat(60_000)));
    assert!(hidden.chars().count() < 500, "{}", hidden.len());
    assert!(!line("\u{202e}abc").contains('\u{202e}'));
}

#[test]
fn a_message_that_draws_nothing_has_no_first_line() {
    for blank in ["", " \n ", "\u{200b}\u{2060}", "\u{2067}\n"] {
        assert_eq!(cut_line(blank), None, "{blank:?}");
    }
    let late = format!("{}x", "\u{200b}".repeat(60_000));
    assert_eq!(cut_line(&late), None);
}
