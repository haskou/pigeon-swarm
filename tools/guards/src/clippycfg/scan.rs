// SPDX-License-Identifier: AGPL-3.0-only
//! The identifier `clippy` inside an attribute or a `cfg!`, `cfg_select!` or `cfg_if!` call.
//!
//! The rule is read on the token view of [`crate::lexer`] (comments and every string kind are
//! skipped): a `clippy` token inside the token tree of `#[..]` or `#![..]`, or inside the arguments
//! of a macro call whose last path segment is `cfg`, `cfg_select` or `cfg_if`, is a finding unless
//! `::` follows it (a lint or tool path: `allow(clippy::x)`, `#[clippy::msrv = ".."]`). The lexer
//! reports `r#clippy` as `clippy`, so the raw form counts too. A macro that takes the name from its
//! arguments or a path, and bang substitution, are row 6 of ADR 0029.
//!
//! One shape is excused, in the files of [`RELEASE_GUARD_FILES`] only: [`RELEASE_GUARD`], the
//! attribute `cfg(all(not(clippy), not(debug_assertions)))` directly followed by `compile_error!("..");`,
//! which fails a release build that did not run through `clippy-driver`. A file that defines its own
//! `macro_rules! compile_error` gets no exception.

use super::Finding;
use crate::lexer::{Token, TokenKind};

/// The macros whose arguments hold a cfg predicate.
const CFG_MACROS: [&str; 3] = ["cfg", "cfg_select", "cfg_if"];

/// The `(crate, file)` pairs whose every release build goes through the product artifact checker.
const RELEASE_GUARD_FILES: [(&str, &str); 3] = [
    ("pigeon-node", "src/main.rs"),
    ("pigeon-cli", "src/main.rs"),
    ("pigeon-client", "src/main.rs"),
];

/// The excused tokens, split at spaces (a string literal stands as `""`); the atom is token 8.
const RELEASE_GUARD: &str =
    "# [ cfg ( all ( not ( clippy ) , not ( debug_assertions ) ) ) ] compile_error ! ( \"\" ) ;";
const RELEASE_GUARD_ATOM: usize = 8;

/// Whether `relative_path` of `crate_name` is a file that may carry the release guard.
pub(super) fn is_release_guard_file(crate_name: &str, relative_path: &str) -> bool {
    RELEASE_GUARD_FILES.contains(&(crate_name, relative_path))
}

/// Every `clippy` token of `tokens` that stands in an attribute or a cfg macro and names no path,
/// except the atom of the release guard when `release_guard_file` is set.
pub(super) fn findings(tokens: &[Token], release_guard_file: bool) -> Vec<Finding> {
    // No file that may carry the guard, no excused token: the search runs over nothing.
    let excused = release_guard_atoms(if release_guard_file { tokens } else { &[] });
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
            && !excused.contains(&index)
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

/// The token index of the atom in every release guard of `tokens`; none when the file defines its
/// own `macro_rules! compile_error`.
fn release_guard_atoms(tokens: &[Token]) -> Vec<usize> {
    let text: Vec<String> = tokens
        .iter()
        .map(|token| match &token.kind {
            TokenKind::Ident { name, raw: false } => name.clone(),
            TokenKind::Ident { name, raw: true } => format!("r#{name}"),
            TokenKind::Str(_) => "\"\"".to_owned(),
            TokenKind::Punct(character) => character.to_string(),
            TokenKind::OtherLiteral | TokenKind::Lifetime => "?".to_owned(),
        })
        .collect();
    if text
        .windows(3)
        .any(|three| three == ["macro_rules", "!", "compile_error"])
    {
        return Vec::new();
    }
    let shape: Vec<&str> = RELEASE_GUARD.split(' ').collect();
    text.windows(shape.len())
        .enumerate()
        .filter(|(_, window)| window.iter().zip(&shape).all(|(have, want)| have == want))
        .map(|(start, _)| start + RELEASE_GUARD_ATOM)
        .collect()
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
