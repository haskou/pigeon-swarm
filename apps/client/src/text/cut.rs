// SPDX-License-Identifier: AGPL-3.0-only
//! How much of a message is drawn: a bounded piece at a time.
//!
//! The page has one element for each line of a message, and one message holds
//! up to 257 991 bytes, which can all be line feeds. Without a bound one
//! message of a contact stops the window each time its chat opens. So a message
//! is cut into pieces, and the person asks for each one after the first.
//!
//! Only the drawing is cut: nothing here changes, stores or drops a text. A
//! piece ends with a line where it can: the end of a paragraph stands for that
//! line feed. An empty line has a line feed as its text, for an engine copies
//! nothing for an empty paragraph; the last line of the text stays empty. A line
//! longer than a piece is cut too, and its parts are drawn in one paragraph, so
//! what is copied has no line end that nobody wrote and the line keeps its
//! direction.

/// The lines of a message in one piece, each one paragraph of the page. A
/// piece of 24 lines and the box under it fit in the messages of a window
/// 800 px high, so a new piece is in view whole; a page of 50 messages stays
/// at 1 200 paragraphs.
pub const LINES_PER_PIECE: usize = 24;

/// The characters of a message in one piece: about as high as its lines. One
/// line can be as long as the whole message, so the lines alone bound nothing.
pub const CHARACTERS_PER_PIECE: usize = 2_000;

/// The elements one piece makes in the body of a message: its lines, the
/// element around them, and the part of a line that is cut.
pub const ELEMENTS_PER_PIECE: usize = LINES_PER_PIECE + 2;

/// One piece of a message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Piece<'a> {
    /// Its text.
    pub text: &'a str,
    /// It starts inside the last line of the piece before it.
    pub goes_on: bool,
}

/// The part of a message that is drawn.
#[derive(Clone, PartialEq, Eq)]
pub struct Cut<'a> {
    /// The pieces, in the order of the text. There is at least one.
    pub pieces: Vec<Piece<'a>>,
    /// The pieces end with the end of the text.
    pub whole: bool,
    /// The last piece ends inside a line.
    inside: bool,
}

/// One line of a message, as far as it is drawn.
#[derive(Clone, PartialEq, Eq)]
pub struct DrawnLine<'a> {
    /// Its parts, each with the number of its piece, from 1.
    pub parts: Vec<(usize, &'a str)>,
    /// It is longer than a piece holds, so it has or gets more than one part.
    pub split: bool,
}

/// The lines that start in one piece.
#[derive(Clone, PartialEq, Eq)]
pub struct Block<'a> {
    /// The number of the piece, from 1.
    pub piece: usize,
    /// The lines. There is at least one.
    pub lines: Vec<DrawnLine<'a>>,
}

impl<'a> Cut<'a> {
    /// The lines of the text, by the piece each one starts in. A piece that
    /// only goes on with a line has no block of its own.
    #[must_use]
    pub fn blocks(&self) -> Vec<Block<'a>> {
        let mut blocks: Vec<Block<'a>> = Vec::new();
        for (number, piece) in (1..).zip(&self.pieces) {
            let mut lines = piece.text.split('\n');
            if piece.goes_on
                && let Some(line) = last_line(&mut blocks)
                && let Some(part) = lines.next()
            {
                line.parts.push((number, part));
                line.split = true;
            }
            let lines: Vec<DrawnLine<'a>> = lines
                .map(|line| DrawnLine {
                    parts: vec![(number, line)],
                    split: false,
                })
                .collect();
            if !lines.is_empty() {
                blocks.push(Block {
                    piece: number,
                    lines,
                });
            }
        }
        if self.inside
            && let Some(line) = last_line(&mut blocks)
        {
            line.split = true;
        }
        blocks
    }
}

/// The last line of `blocks`.
fn last_line<'b, 'a>(blocks: &'b mut [Block<'a>]) -> Option<&'b mut DrawnLine<'a>> {
    blocks.last_mut()?.lines.last_mut()
}

/// The first `wanted` pieces of `text`, or all of them when it has fewer. At
/// least one is given.
#[must_use]
pub fn cut(text: &str, wanted: usize) -> Cut<'_> {
    let (first, mut end) = next_piece(text);
    let mut pieces = vec![Piece {
        text: first,
        goes_on: false,
    }];
    while pieces.len() < wanted {
        let (left, goes_on) = match end {
            End::OfText => break,
            End::OfLine(left) => (left, false),
            End::InLine(left) => (left, true),
        };
        let (text, after) = next_piece(left);
        pieces.push(Piece { text, goes_on });
        end = after;
    }
    Cut {
        pieces,
        whole: end == End::OfText,
        inside: matches!(end, End::InLine(_)),
    }
}

/// Where a piece ends, and the text after it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End<'a> {
    /// With the text.
    OfText,
    /// With a line: its line feed is in no piece.
    OfLine(&'a str),
    /// Inside a line that is too long.
    InLine(&'a str),
}

/// The first piece of `text`, and where it ends. A piece that has as many lines
/// as it holds ends with the last of them. One that has as many characters ends
/// with the last line that ends in its second half; else inside a line, after
/// the last space of that half; else after its last character. A character is a
/// Unicode scalar value here, so what a person sees as one character can be cut.
/// Its parts stay beside each other in one paragraph: a letter and its accent
/// are still drawn as one, but a flag, a joined emoji or a conjunct is drawn in
/// its parts. What is copied is whole.
fn next_piece(text: &str) -> (&str, End<'_>) {
    let line_end = |at: usize| (&text[..at], End::OfLine(&text[at + 1..]));
    let (mut lines, mut feed, mut space) = (0, None, None);
    for (count, (at, character)) in text.char_indices().enumerate() {
        let full = count == CHARACTERS_PER_PIECE;
        let second_half = count >= CHARACTERS_PER_PIECE / 2;
        if character == '\n' {
            lines += 1;
            if full || lines == LINES_PER_PIECE {
                return line_end(at);
            }
            feed = second_half.then_some(at);
        } else if full {
            return feed.map_or_else(
                || {
                    let (piece, rest) = text.split_at(space.unwrap_or(at));
                    (piece, End::InLine(rest))
                },
                line_end,
            );
        } else if second_half && character.is_whitespace() {
            space = Some(at + character.len_utf8());
        }
    }
    (text, End::OfText)
}
