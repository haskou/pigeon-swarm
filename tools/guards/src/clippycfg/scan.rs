// SPDX-License-Identifier: AGPL-3.0-only
//! The identifier `clippy` inside an attribute or a `cfg!`, `cfg_select!` or `cfg_if!` call.
//!
//! The rule is read on the token view of [`crate::lexer`] (comments and every string kind are
//! skipped): a `clippy` token inside the token tree of `#[..]` or `#![..]`, or inside the arguments
//! of a macro call whose last path segment is `cfg`, `cfg_select` or `cfg_if`, is a finding unless
//! `::` follows it (a lint or tool path: `allow(clippy::x)`, `#[clippy::msrv = ".."]`). The lexer
//! reports `r#clippy` as `clippy`, so the raw form counts too. A macro that takes the name from its
//! arguments or a path, and bang substitution, are row 6 of ADR 0004 section 10.

use super::Finding;
use crate::lexer::Token;

/// The macros whose arguments hold a cfg predicate.
const CFG_MACROS: [&str; 3] = ["cfg", "cfg_select", "cfg_if"];

/// Every `clippy` token of `tokens` that stands in an attribute or a cfg macro and names no path.
pub(super) fn findings(tokens: &[Token]) -> Vec<Finding> {
    // One flag per open group: the group lies inside an attribute or a cfg macro call.
    let mut watched: Vec<bool> = Vec::new();
    let mut found = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if ['(', '[', '{'].iter().any(|open| token.is_punct(*open)) {
            let inside = watched.last().copied().unwrap_or(false);
            watched.push(inside || opens_watched_group(tokens, index));
        } else if [')', ']', '}'].iter().any(|close| token.is_punct(*close)) {
            watched.pop();
        } else if token.ident() == Some("clippy")
            && watched.last().copied().unwrap_or(false)
            && !starts_path(tokens, index)
        {
            found.push(Finding {
                line: token.line,
                detail: "the identifier `clippy` stands in an attribute or a cfg macro: it is the cfg atom that only a clippy run sets, so it makes code that clippy reads differ from code the product builds; only a lint or tool path (`clippy::lint_name`) is allowed"
                    .to_owned(),
            });
        }
    }
    found
}

/// Whether the group opened at `open` is an attribute bracket (`#[` or `#![`) or the arguments of
/// a cfg macro call (`cfg!(..)`, `cfg_if::cfg_if! { .. }`).
fn opens_watched_group(tokens: &[Token], open: usize) -> bool {
    let before = |distance: usize| open.checked_sub(distance).map(|index| &tokens[index]);
    let attribute = tokens[open].is_punct('[')
        && (before(1).is_some_and(|token| token.is_punct('#'))
            || (before(1).is_some_and(|token| token.is_punct('!'))
                && before(2).is_some_and(|token| token.is_punct('#'))));
    let cfg_macro = before(1).is_some_and(|token| token.is_punct('!'))
        && before(2)
            .and_then(Token::ident)
            .is_some_and(|name| CFG_MACROS.contains(&name));
    attribute || cfg_macro
}

/// Whether the token at `index` is followed by `::`.
fn starts_path(tokens: &[Token], index: usize) -> bool {
    tokens
        .get(index + 1)
        .is_some_and(|token| token.is_punct(':'))
        && tokens
            .get(index + 2)
            .is_some_and(|token| token.is_punct(':'))
}
