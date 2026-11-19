// SPDX-License-Identifier: AGPL-3.0-only
//! The scanner behind `tests/it/source_rules.rs`: it reads product source as text
//! with comments and literals blanked, so a rule cannot be hidden in a comment
//! or a string and cannot be fooled by one.
//!
//! The rule of the scanner modules (ADR 0001 section 2.7); the generator rule and
//! the guarded-import rule of `tests/it/source_rules.rs` use `code_only` too:
//!
//! - public key bytes are parsed only in the key adapter `keys`, a key pair
//!   is assembled from bytes only in `keys/records.rs`, and libsignal's
//!   `IdentityKey::decode` is named nowhere ([`key_parse`]).
//!
//! The decrypt rule and the clock rule of this scanner are `clippy.toml`
//! entries since PS-757 (`tools/guards/clippy-bans.toml`, `clippy.toml` of this
//! crate, their controls in `tools/guards/fixtures/clippy-bans` and
//! `examples/forbidden_calls.rs`; the table of the deleted fixtures is in the
//! module doc of `tests/clippy_disallowed.rs`).
//!
//! Every way past a rule that a reviewer or this file found is a permanent
//! fixture under `tests/fixtures/` (handbook: guards need adversarial
//! fixtures).

pub mod capability;
pub mod key_parse;

/// Replaces comments with spaces and the content of string and char literals
/// with spaces, keeping every newline and every code character in place.
pub fn code_only(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut at = 0;
    while at < chars.len() {
        let next = chars.get(at + 1).copied();
        at = match (chars[at], next) {
            ('/', Some('/')) => blank_line_comment(&chars, at, &mut out),
            ('/', Some('*')) => blank_block_comment(&chars, at, &mut out),
            ('"', _) => blank_string(&chars, at, &mut out),
            ('r', _) if starts_raw_string(&chars, at) => blank_raw_string(&chars, at, &mut out),
            ('\'', _) => blank_char_literal(&chars, at, &mut out),
            (other, _) => {
                out.push(other);
                at + 1
            }
        };
    }
    out
}

/// Pushes a space, or the newline itself so that line numbers survive.
fn push_blank(character: char, out: &mut String) {
    out.push(if character == '\n' { '\n' } else { ' ' });
}

fn blank_line_comment(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut at = start;
    while at < chars.len() && chars[at] != '\n' {
        out.push(' ');
        at += 1;
    }
    at
}

/// Block comments nest in Rust.
fn blank_block_comment(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut depth = 0_usize;
    let mut at = start;
    while at < chars.len() {
        let pair = (chars[at], chars.get(at + 1).copied());
        if pair == ('/', Some('*')) {
            depth += 1;
            out.push_str("  ");
            at += 2;
        } else if pair == ('*', Some('/')) {
            depth -= 1;
            out.push_str("  ");
            at += 2;
            if depth == 0 {
                break;
            }
        } else {
            push_blank(chars[at], out);
            at += 1;
        }
    }
    at
}

/// A normal string literal, honouring backslash escapes.
fn blank_string(chars: &[char], start: usize, out: &mut String) -> usize {
    out.push('"');
    let mut at = start + 1;
    while at < chars.len() && chars[at] != '"' {
        let width = if chars[at] == '\\' { 2 } else { 1 };
        for character in chars.iter().skip(at).take(width) {
            push_blank(*character, out);
        }
        at += width;
    }
    if at < chars.len() {
        out.push('"');
        at += 1;
    }
    at
}

/// Number of `#` after an `r` that starts a raw string, if it is one.
fn raw_string_hashes(chars: &[char], start: usize) -> Option<usize> {
    let hashes = chars[start + 1..]
        .iter()
        .take_while(|character| **character == '#')
        .count();
    (chars.get(start + 1 + hashes) == Some(&'"')).then_some(hashes)
}

/// Whether the `r` at `start` opens a raw string: `r"…"`, `r#"…"#`, and the
/// byte and C forms `br"…"`, `br#"…"#`, `cr"…"`, `cr#"…"#`. An `r` that ends an
/// identifier (`bar"`) is not one.
fn starts_raw_string(chars: &[char], start: usize) -> bool {
    if raw_string_hashes(chars, start).is_none() {
        return false;
    }
    let has_prefix = start > 0 && matches!(chars[start - 1], 'b' | 'c');
    let before_literal = start.checked_sub(1 + usize::from(has_prefix));
    before_literal.is_none_or(|at| !is_identifier_char(chars[at]))
}

fn blank_raw_string(chars: &[char], start: usize, out: &mut String) -> usize {
    let hashes = raw_string_hashes(chars, start).unwrap_or(0);
    let closing: Vec<char> = std::iter::once('"')
        .chain(std::iter::repeat_n('#', hashes))
        .collect();
    let body_start = start + 2 + hashes;
    out.push('r');
    out.extend(std::iter::repeat_n('#', hashes));
    out.push('"');
    let mut at = body_start;
    while at < chars.len() && !chars[at..].starts_with(&closing) {
        push_blank(chars[at], out);
        at += 1;
    }
    for character in chars.iter().skip(at).take(closing.len()) {
        out.push(*character);
    }
    (at + closing.len()).min(chars.len())
}

/// A char literal (`'x'`, `'\n'`, `'"'`) is blanked; a lifetime (`'a`) is not.
fn blank_char_literal(chars: &[char], start: usize, out: &mut String) -> usize {
    let closing = if chars.get(start + 1) == Some(&'\\') {
        // The escaped character itself may be a quote (`'\''`): look after it.
        chars
            .iter()
            .skip(start + 3)
            .position(|character| *character == '\'')
            .map(|offset| start + 3 + offset)
    } else {
        (chars.get(start + 2) == Some(&'\'')).then_some(start + 2)
    };
    let Some(closing) = closing else {
        out.push('\'');
        return start + 1;
    };
    out.push('\'');
    out.extend(std::iter::repeat_n(' ', closing - start - 1));
    out.push('\'');
    closing + 1
}

fn is_identifier_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}
