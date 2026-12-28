// SPDX-License-Identifier: AGPL-3.0-only
//! The pieces of a long message: where each one ends, and that none loses a
//! character.

use crate::port::chat::MAX_MESSAGE_BYTES;
use crate::text::cut::{CHARACTERS_PER_PIECE, Cut, LINES_PER_PIECE, cut};

/// `count` lines, each with its number.
fn numbered(count: usize) -> String {
    let lines: Vec<String> = (0..count).map(|line| format!("line {line}")).collect();
    lines.join("\n")
}

/// The texts of the pieces of `shown`.
fn texts<'a>(shown: &Cut<'a>) -> Vec<&'a str> {
    shown.pieces.iter().map(|piece| piece.text).collect()
}

#[test]
fn a_message_of_one_piece_is_whole() {
    let at_the_bound = numbered(LINES_PER_PIECE);
    let one_long_line = "x".repeat(CHARACTERS_PER_PIECE);
    for text in ["", "one line", &at_the_bound, &one_long_line] {
        let shown = cut(text, 1);
        assert_eq!(texts(&shown), [text]);
        assert!(shown.whole, "{} characters", text.len());
    }
}

#[test]
fn a_line_more_than_a_piece_holds_is_left() {
    let text = numbered(LINES_PER_PIECE + 1);
    let shown = cut(&text, 1);
    assert_eq!(texts(&shown), [numbered(LINES_PER_PIECE)]);
    assert!(!shown.whole);
    let last = format!("line {LINES_PER_PIECE}");
    let shown = cut(&text, 2);
    assert_eq!(texts(&shown), [numbered(LINES_PER_PIECE), last]);
    assert!(shown.whole);
}

#[test]
fn an_empty_last_line_is_a_line_like_any_other() {
    let text = format!("{}\n", numbered(LINES_PER_PIECE));
    assert!(!cut(&text, 1).whole);
    assert_eq!(texts(&cut(&text, 2))[1], "");
    assert!(cut(&text, 2).whole);
}

#[test]
fn a_line_that_is_too_long_ends_after_a_space() {
    let word = "word ";
    let text = word.repeat(CHARACTERS_PER_PIECE);
    let shown = cut(&text, 2);
    assert_eq!(texts(&shown)[0], word.repeat(CHARACTERS_PER_PIECE / 5));
    assert!(texts(&shown)[1].starts_with("word "));
    assert!(shown.pieces[1].goes_on);
}

#[test]
fn a_line_with_no_space_ends_after_as_many_unicode_scalar_values_as_a_piece_holds() {
    // The only space is in the first half: the piece does not stop there.
    let text = format!("a {}", "é😀".repeat(CHARACTERS_PER_PIECE));
    let shown = cut(&text, 1);
    assert_eq!(texts(&shown)[0].chars().count(), CHARACTERS_PER_PIECE);
    assert!(!shown.whole);
}

#[test]
fn the_pieces_together_hold_the_whole_text() {
    let long_lines = format!("{}\n\n{}", "wide words ".repeat(900), "x".repeat(9_000));
    for text in [numbered(100), long_lines, "\n".repeat(500)] {
        let shown = cut(&text, usize::MAX);
        assert!(shown.whole);
        let mut rest = text.as_str();
        for (place, piece) in shown.pieces.iter().enumerate() {
            if place > 0 && !piece.goes_on {
                // The one thing between two pieces is the line feed that ended the first.
                rest = rest.strip_prefix('\n').expect("a line feed");
            }
            rest = rest
                .strip_prefix(piece.text)
                .unwrap_or_else(|| panic!("piece {place} is not the next part of the text"));
        }
        assert_eq!(rest, "");
    }
}

#[test]
fn no_piece_of_the_largest_message_passes_a_bound() {
    for text in [
        "\n".repeat(MAX_MESSAGE_BYTES),
        "x".repeat(MAX_MESSAGE_BYTES),
        "a\n".repeat(MAX_MESSAGE_BYTES / 2),
    ] {
        for piece in cut(&text, 5).pieces {
            assert!(piece.text.split('\n').count() <= LINES_PER_PIECE);
            assert!(piece.text.chars().count() <= CHARACTERS_PER_PIECE);
        }
    }
}

#[test]
fn a_piece_ends_at_a_line_feed_of_its_second_half_and_cuts_no_short_line() {
    let head = format!("{}\nshort line", "a ".repeat(750));
    for tail in ["x".repeat(3_000), "word ".repeat(600)] {
        let text = format!("{head}\n{tail}");
        let shown = cut(&text, 1);
        assert_eq!(texts(&shown)[0], head);
        assert!(!cut(&text, 2).pieces[1].goes_on);
    }
}

#[test]
fn the_lines_of_a_message_are_the_lines_of_its_text() {
    let long = "wide words ".repeat(500);
    let text = format!("{}\n{long}\n\nend", numbered(LINES_PER_PIECE + 3));
    let blocks = cut(&text, usize::MAX).blocks();
    let lines: Vec<String> = blocks
        .iter()
        .flat_map(|block| &block.lines)
        .map(|line| line.parts.iter().map(|(_, part)| *part).collect())
        .collect();
    assert_eq!(lines, text.split('\n').collect::<Vec<_>>());
    let split: Vec<usize> = blocks
        .iter()
        .flat_map(|block| &block.lines)
        .filter(|line| line.split)
        .map(|line| line.parts.len())
        .collect();
    assert_eq!(split.len(), 1, "one line is longer than a piece");
    assert!(split[0] > 1);
}

#[test]
fn a_line_that_is_cut_is_known_before_its_next_part_is_drawn() {
    let text = "x".repeat(CHARACTERS_PER_PIECE + 1);
    let split = |pieces| cut(&text, pieces).blocks()[0].lines[0].split;
    assert!(split(1));
    assert!(split(2));
    let text = numbered(LINES_PER_PIECE + 1);
    assert!(
        !cut(&text, 1).blocks()[0]
            .lines
            .iter()
            .any(|line| line.split)
    );
}
