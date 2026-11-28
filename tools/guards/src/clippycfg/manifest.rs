// SPDX-License-Identifier: AGPL-3.0-only
//! `cfg(…)` expressions in manifests and cargo config files that name the atom `clippy`.
//!
//! Cargo reads a cfg expression from the key of a target table (`[target.'cfg(clippy)'.dependencies]`,
//! `[target.'cfg(not(clippy))']` in a config file) and from the `check-cfg` entries of
//! `[lints.rust.unexpected_cfgs]`. Cargo asks `rustc --print=cfg` for the names that hold, and
//! whether that answer holds `clippy` under `cargo clippy` is an implementation detail of the
//! wrapper, so a dependency or a flag that depends on it could differ between the clippy run and
//! the product build. The scan refuses the word inside every `cfg(…)` group of the file; a name
//! spelled with a TOML escape is row 6 of ADR 0004 section 10.

use super::Finding;
use crate::lexer::is_ident_char;

/// Findings for every `cfg(…)` group of `text` that names `clippy`.
pub(super) fn findings(text: &str) -> Vec<Finding> {
    let chars: Vec<char> = text
        .lines()
        .flat_map(|line| {
            // A whole-line comment is not a cfg expression; a trailing one is read as text (a
            // mention there fails loudly, which is the safe side).
            let comment = line.trim_start().starts_with('#');
            line.chars()
                .map(move |character| if comment { ' ' } else { character })
                .chain(std::iter::once('\n'))
        })
        .collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let starts_word = chars[at] == 'c'
            && chars[at..].starts_with(&['c', 'f', 'g'])
            && !at
                .checked_sub(1)
                .is_some_and(|before| is_ident_char(chars[before]));
        if starts_word && let Some((open, close)) = group_after(&chars, at + 3) {
            let group: String = chars[open + 1..close].iter().collect();
            if contains_word(&group, "clippy") {
                let line = 1 + chars[..at].iter().filter(|k| **k == '\n').count();
                found.push(Finding {
                    line,
                    detail: "a `cfg(…)` expression names the atom `clippy`: the atom is set by a clippy run only, so a manifest or config that depends on it makes the clippy run differ from the product build".to_owned(),
                });
            }
        }
        at += 1;
    }
    found.dedup_by_key(|finding| finding.line);
    found
}

/// The delimiters of the `(…)` group that starts after optional spaces at `from`.
fn group_after(chars: &[char], from: usize) -> Option<(usize, usize)> {
    let mut open = from;
    while chars.get(open).is_some_and(|k| matches!(k, ' ' | '\t')) {
        open += 1;
    }
    if chars.get(open) != Some(&'(') {
        return None;
    }
    let mut depth = 0_usize;
    for (offset, character) in chars[open..].iter().enumerate() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, open + offset));
                }
            }
            _ => {}
        }
    }
    // An unterminated group is read to the end of the file.
    Some((open, chars.len()))
}

/// True when `word` stands in `text` between two characters that cannot be part of an identifier.
fn contains_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(start, _)| {
        !text[..start].chars().next_back().is_some_and(is_ident_char)
            && !text[start + word.len()..]
                .chars()
                .next()
                .is_some_and(is_ident_char)
    })
}
