// SPDX-License-Identifier: AGPL-3.0-only
//! `cfg_select!` arm scanning for [`crate::cfgscan`] (PS-802).
//!
//! A `cfg_select!` arm writes its predicate before `=>` instead of inside a
//! `cfg(…)`, so a bare `unix` or `windows` arm is invisible to the
//! identifier scan that catches `target_*` keys. This module finds the
//! invocation's delimited body (the `(`/`[`/`{` after the `!`) and returns
//! the start of every arm predicate that names a platform key. Arm bodies
//! are skipped, so a name used inside an arm is not mistaken for a
//! predicate. An arm body is either a delimited group or an expression that
//! runs to the next top-level comma or the end of the body.
//!
//! The rule fails closed. [`scan`] answers [`ScanResult::Clean`] only for a
//! fully parsed invocation (`cfg_select` `!` a delimited body, every arm
//! parsed) whose predicates contain no `$` and name no platform key. Anything
//! else is [`ScanResult::Unparsed`], and the caller reports the identifier
//! itself: a rename (`use std::cfg_select as pick`), a re-export, a macro
//! that forwards `cfg_select!{ $($t)* }`, a `$p:meta` predicate, an unclosed
//! body or an arm that does not parse all expand to code this lexical scan
//! cannot see, so any of them could name a platform.

use super::idents;
use crate::lexer::rustc_whitespace;
use crate::rules::is_platform_cfg_ident;

/// The delimiter pairs a `cfg_select!` body and its arm bodies may use.
const DELIMITERS: [(char, char); 3] = [('(', ')'), ('[', ']'), ('{', '}')];

/// What a `cfg_select` identifier means for the fail-closed rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanResult {
    /// A fully parsed invocation whose predicates name no platform key.
    Clean,
    /// The char indices of the arm predicates that name a platform key.
    Platform(Vec<usize>),
    /// Not a fully parsed invocation, or a predicate holding `$`: the
    /// identifier itself is a platform hit.
    Unparsed,
}

/// The pair `(open, close)` of the delimiter at `index`, if it is one.
fn delimiter_at(code: &[char], index: usize) -> Option<(char, char)> {
    let character = *code.get(index)?;
    DELIMITERS
        .iter()
        .copied()
        .find(|(open, _)| *open == character)
}

/// Index of the `close` of `delimiter`, matching the `open` at `open`.
fn matching_delimiter(code: &[char], open: usize, delimiter: (char, char)) -> Option<usize> {
    let (open_char, close_char) = delimiter;
    let mut depth = 0usize;
    for (index, &character) in code.iter().enumerate().skip(open) {
        if character == open_char {
            depth += 1;
        } else if character == close_char {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

/// Index of the first character at or after `from` that is not rustc
/// whitespace.
fn skip_whitespace(code: &[char], from: usize) -> usize {
    let mut index = from;
    while code.get(index).is_some_and(|&k| rustc_whitespace(k)) {
        index += 1;
    }
    index
}

/// Index of the first character at or after `from` that is neither rustc
/// whitespace nor a comma (the separator between `cfg_select!` arms).
fn skip_separators(code: &[char], from: usize) -> usize {
    let mut index = from;
    while code
        .get(index)
        .is_some_and(|&k| k == ',' || rustc_whitespace(k))
    {
        index += 1;
    }
    index
}

/// Index of the first `=>` at or after `from` that is outside any nested
/// delimiter, if there is one.
fn top_level_arrow(code: &[char], from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut index = from;
    while index + 1 < code.len() {
        match code[index] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 && code[index + 1] == '>' => return Some(index),
            _ => {}
        }
        index += 1;
    }
    None
}

/// End of an expression arm body at or after `from`: the next comma outside
/// any nested delimiter, or the end of the body.
///
/// `None` when a top-level `=>` comes first: that is another arm whose comma
/// is missing, so the arm did not parse and the caller must fail closed.
fn expression_end(code: &[char], from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut index = from;
    while index < code.len() {
        match code[index] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 && code.get(index + 1) == Some(&'>') => return None,
            ',' if depth == 0 => return Some(index),
            _ => {}
        }
        index += 1;
    }
    Some(code.len())
}

/// The next arm at or after `from`: the start and end of its predicate, and
/// the index just after its body.
///
/// The body is a delimited group when it starts with one, and otherwise an
/// expression that ends at the next top-level comma or at the end of the
/// text. `None` when there is no top-level `=>` or no body.
fn next_arm(code: &[char], from: usize) -> Option<(usize, usize, usize)> {
    let start = skip_separators(code, from);
    if start >= code.len() {
        return None;
    }
    let arrow = top_level_arrow(code, start)?;
    if code[start..arrow]
        .iter()
        .all(|&character| rustc_whitespace(character))
    {
        return None;
    }
    let body_start = skip_whitespace(code, arrow + 2);
    if body_start >= code.len() {
        return None;
    }
    let after_body = match delimiter_at(code, body_start) {
        Some(delimiter) => matching_delimiter(code, body_start, delimiter)? + 1,
        None => expression_end(code, body_start)?,
    };
    if after_body == body_start {
        return None;
    }
    Some((start, arrow, after_body))
}

/// The start and end (the `=>`) of every arm predicate in `body`, or `None`
/// when an arm does not parse.
fn arm_ranges(body: &[char]) -> Option<Vec<(usize, usize)>> {
    let mut ranges = Vec::new();
    let mut at = 0;
    loop {
        let start = skip_separators(body, at);
        if start >= body.len() {
            return Some(ranges);
        }
        let (predicate_start, predicate_end, after_body) = next_arm(body, start)?;
        ranges.push((predicate_start, predicate_end));
        at = after_body;
    }
}

/// Scans the `cfg_select` whose identifier ends at `after_ident`.
///
/// Fails closed: unless the text is `cfg_select` `!` a closed delimited body
/// with every arm parsed and no `$` in any predicate, the answer is
/// [`ScanResult::Unparsed`].
#[must_use]
pub(crate) fn scan(code: &[char], after_ident: usize) -> ScanResult {
    let mut at = skip_whitespace(code, after_ident);
    if code.get(at) != Some(&'!') {
        return ScanResult::Unparsed;
    }
    at = skip_whitespace(code, at + 1);
    let Some(delimiter) = delimiter_at(code, at) else {
        return ScanResult::Unparsed;
    };
    let Some(close) = matching_delimiter(code, at, delimiter) else {
        return ScanResult::Unparsed;
    };
    let body = &code[at + 1..close];
    let Some(arms) = arm_ranges(body) else {
        return ScanResult::Unparsed;
    };
    if arms
        .iter()
        .any(|(start, end)| body[*start..*end].contains(&'$'))
    {
        return ScanResult::Unparsed;
    }
    let starts: Vec<usize> = arms
        .iter()
        .filter(|(start, end)| {
            idents(&body[*start..*end])
                .iter()
                .any(|name| is_platform_cfg_ident(name))
        })
        .map(|(start, _)| *start + at + 1)
        .collect();
    if starts.is_empty() {
        ScanResult::Clean
    } else {
        ScanResult::Platform(starts)
    }
}
