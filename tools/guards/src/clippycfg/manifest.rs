// SPDX-License-Identifier: AGPL-3.0-only
//! `cfg(…)` expressions in manifests and cargo config files that name the atom `clippy`.
//!
//! Cargo reads a cfg expression from the key of a target table (`[target.'cfg(clippy)'.dependencies]`,
//! `[target.'cfg(not(clippy))']` in a config file) and from the `check-cfg` entries of
//! `[lints.rust.unexpected_cfgs]`. Cargo asks `rustc --print=cfg` for the names that hold, and
//! whether that answer holds `clippy` under `cargo clippy` is an implementation detail of the
//! wrapper, so a dependency or a flag that depends on it could differ between the clippy run and the
//! product build. The scan refuses the word inside every `cfg(…)` group of the file.
//!
//! A TOML basic string can spell a character as `\u0063`, so a header, a key or a value need not read
//! `cfg(clippy)` or a flag name as text (`"cf\u0067(c\u006cippy)"`,
//! `"-Zcrate\u002dattr=..."`, a `"""` string whose line ends with a backslash). Cargo decodes all of
//! them. The scan does not decode: it refuses a backslash inside any basic string of the file, key,
//! header or value, single-line or multi-line, and so reads every other string as the text it is. No
//! manifest or cargo config of this repository has one, and a legitimate need has the literal string
//! form (`'…'`), which decodes nothing. A `cfg(…)` group that holds a backslash is refused as well.

use super::Finding;
use super::contains_word;

/// Findings for every `cfg(…)` group of `text` that names `clippy` or holds an escape.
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
                .is_some_and(|before| crate::lexer::is_ident_char(chars[before]));
        if starts_word && let Some((open, close)) = group_after(&chars, at + 3) {
            let group: String = chars[open + 1..close].iter().collect();
            let line = 1 + chars[..at].iter().filter(|k| **k == '\n').count();
            if contains_word(&group, "clippy") {
                found.push(finding(line, "names the atom `clippy`"));
            } else if group.contains('\\') {
                found.push(finding(
                    line,
                    "holds an escape sequence, so it cannot be read as text",
                ));
            }
        }
        at += 1;
    }
    found.extend(escaped_string_findings(text));
    found.sort_by_key(|finding| finding.line);
    found.dedup_by_key(|finding| finding.line);
    found
}

/// Findings for every line of `text` that holds a backslash inside a TOML basic string (`"…"` or
/// `"""…"""`): the one place TOML decodes escapes. See the module documentation.
fn escaped_string_findings(text: &str) -> Vec<Finding> {
    escaped_string_lines(text)
        .into_iter()
        .map(|line| Finding {
            line,
            detail: "a basic string holds an escape sequence, so the text it spells (a key, a cfg name, a flag such as `crate-attr`) cannot be read from the file: write it without a backslash, as a literal string if it needs one"
                .to_owned(),
        })
        .collect()
}

/// The lines (ascending, once each) with a backslash inside a basic string, single-line or
/// multi-line. Comments and literal strings (`'…'`, `'''…'''`) are skipped: they decode nothing.
fn escaped_string_lines(text: &str) -> Vec<usize> {
    let chars: Vec<char> = text.chars().collect();
    let mut lines = Vec::new();
    let mut line = 1;
    let mut at = 0;
    while at < chars.len() {
        match chars[at] {
            '\n' => {
                line += 1;
                at += 1;
            }
            '#' => {
                while at < chars.len() && chars[at] != '\n' {
                    at += 1;
                }
            }
            quote @ ('"' | '\'') => {
                let multi = chars[at..].starts_with(&[quote; 3]);
                at += if multi { 3 } else { 1 };
                while at < chars.len() {
                    if quote == '"' && chars[at] == '\\' {
                        lines.push(line);
                        // The escaped character is part of the escape (a line break included).
                        line += usize::from(chars.get(at + 1) == Some(&'\n'));
                        at += 2;
                    } else if multi && chars[at..].starts_with(&[quote; 3]) {
                        at += 3;
                        break;
                    } else if !multi && (chars[at] == quote || chars[at] == '\n') {
                        // A single-line string ends at its quote; an unterminated one at the line end.
                        at += usize::from(chars[at] == quote);
                        break;
                    } else {
                        line += usize::from(chars[at] == '\n');
                        at += 1;
                    }
                }
            }
            _ => at += 1,
        }
    }
    lines.dedup();
    lines
}

fn finding(line: usize, what: &str) -> Finding {
    Finding {
        line,
        detail: format!(
            "a `cfg(…)` expression {what}: the atom is set by a clippy run only, so a manifest or config that depends on it makes the clippy run differ from the product build"
        ),
    }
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
