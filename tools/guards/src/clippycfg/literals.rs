// SPDX-License-Identifier: AGPL-3.0-only
//! String literals that name the atom `clippy`, in a build script and in every other source file.
//!
//! In a build script: a build script sets a cfg by printing a directive: `cargo:rustc-cfg=clippy` or
//! `cargo::rustc-cfg=clippy` (and `rustc-check-cfg`, which declares the name). The directive is text,
//! so the scan reads literals, not identifiers: plain, raw, byte and C strings, with every escape
//! decoded (`"\x63lippy"`, `"\u{63}lippy"`, a `\` before a line break), and the pieces of a
//! `concat!(…)` joined, because `concat!("cl", "ippy")` is one literal for rustc.
//!
//! In every other file (members and tooling, tests included): a string is text that a procedural
//! macro of a dependency can parse into tokens and print into a type, path, const-generic block or
//! attribute position (`syn::parse_str`, `.parse::<T>()`, `LitStr::parse`, `Ident::new`), so
//! `cfg(not(clippy))` can be spelled inside it where no identifier of this file names it
//! (libp2p-swarm-derive parses the `to_swarm` string of a `#[behaviour]` attribute into `type
//! ToSwarm = <tokens>`; the same holds for prost and tokio-macros strings). Whether a macro does so
//! is not decided here: the word `clippy` may not stand in any string literal, unless the file has
//! a reviewed row. The literal is read the same way (plain, raw, byte and
//! C strings, every escape decoded, `concat!` joined), so `"\x63lippy"` is the word too.
//!
//! This scan names the forms; what holds a build script is the reviewed digest of each one
//! ([`super::scripts`]), because a script can assemble a directive at run time from text no scan can
//! read.

use super::{Finding, contains_word};
use crate::lexer::{Token, TokenKind};

/// One literal (or one `concat!` of literals) that holds the word `clippy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Hit {
    /// 1-based line of the literal (of the `concat` name for a `concat!`).
    pub(super) line: usize,
    /// The decoded text: every escape resolved, the pieces of a `concat!` joined.
    pub(super) text: String,
}

/// Every literal, in file order, then every `concat!` of literals, that holds the word `clippy`.
pub(super) fn hits(chars: &[char], tokens: &[Token]) -> Vec<Hit> {
    let mut found = Vec::new();
    for token in tokens {
        if let Some(text) = literal_text(chars, token) {
            push_if_named(text, token.line, &mut found);
        }
    }
    for (index, token) in tokens.iter().enumerate() {
        if token.ident() == Some("concat") && is_concat_call(tokens, index) {
            let joined = joined_literals(chars, tokens, index + 2);
            push_if_named(joined, token.line, &mut found);
        }
    }
    found
}

fn push_if_named(text: String, line: usize, found: &mut Vec<Hit>) {
    if contains_word(&text, "clippy") {
        found.push(Hit { line, text });
    }
}

/// One finding for every hit; the message depends on whether the file is a build script.
pub(super) fn findings(chars: &[char], tokens: &[Token], build_script: bool) -> Vec<Finding> {
    hits(chars, tokens)
        .into_iter()
        .map(|hit| Finding {
            line: hit.line,
            detail: if build_script {
                "a string of this build script names `clippy`: a `rustc-cfg` or `rustc-check-cfg` directive with that atom makes a build that clippy reads differ from the product build"
            } else {
                "a string literal names `clippy`: a procedural macro can parse a string into tokens and print it into a type, path or attribute position, so the atom can reach `cfg(not(clippy))` through text no identifier of this file names (add a reviewed row to REVIEWED_ATOM_STRINGS, tools/guards/src/clippycfg/atomstrings.rs, only for a file whose strings are never parsed into tokens)"
            }
            .to_owned(),
        })
        .collect()
}

fn is_concat_call(tokens: &[Token], index: usize) -> bool {
    tokens.get(index + 1).is_some_and(|k| k.is_punct('!'))
        && tokens
            .get(index + 2)
            .is_some_and(|k| ['(', '[', '{'].iter().any(|open| k.is_punct(*open)))
}

/// The decoded literals between the delimiter at `open` and its closing delimiter, in order.
fn joined_literals(chars: &[char], tokens: &[Token], open: usize) -> String {
    let mut depth = 0_usize;
    let mut joined = String::new();
    for token in &tokens[open..] {
        if ['(', '[', '{'].iter().any(|k| token.is_punct(*k)) {
            depth += 1;
        } else if [')', ']', '}'].iter().any(|k| token.is_punct(*k)) {
            depth -= 1;
            if depth == 0 {
                break;
            }
        } else if let Some(text) = literal_text(chars, token) {
            joined.push_str(&text);
        }
    }
    joined
}

/// The decoded text of a string-like literal token, `None` for any other token.
fn literal_text(chars: &[char], token: &Token) -> Option<String> {
    if !matches!(token.kind, TokenKind::Str(_) | TokenKind::OtherLiteral) {
        return None;
    }
    decode(&chars[token.start..token.end])
}

/// Decodes `b"…"`, `c"…"`, `"…"` and the raw forms; `None` for a char, byte char or number.
fn decode(literal: &[char]) -> Option<String> {
    let mut at = 0;
    while at < literal.len() && matches!(literal[at], 'b' | 'c') {
        at += 1;
    }
    let raw = literal.get(at) == Some(&'r');
    at += usize::from(raw);
    let hashes = literal[at..].iter().take_while(|k| **k == '#').count();
    at += hashes;
    if literal.get(at) != Some(&'"') {
        return None;
    }
    let body_start = at + 1;
    let closing = literal.len().saturating_sub(1 + hashes);
    let body_end = if closing >= body_start && literal[closing] == '"' {
        closing
    } else {
        literal.len()
    };
    let body = &literal[body_start..body_end];
    Some(if raw {
        body.iter().collect()
    } else {
        unescape(body)
    })
}

/// The characters a non-raw literal body stands for.
fn unescape(body: &[char]) -> String {
    let mut text = String::new();
    let mut at = 0;
    while at < body.len() {
        if body[at] != '\\' {
            text.push(body[at]);
            at += 1;
            continue;
        }
        at += 1;
        let Some(&escape) = body.get(at) else { break };
        at += 1;
        match escape {
            'n' => text.push('\n'),
            'r' => text.push('\r'),
            't' => text.push('\t'),
            '0' => text.push('\0'),
            'x' => {
                push_code_point(&mut text, &body[at..body.len().min(at + 2)]);
                at = body.len().min(at + 2);
            }
            'u' => {
                let digits_end = body[at..]
                    .iter()
                    .position(|k| *k == '}')
                    .map_or(body.len(), |close| at + close);
                let digits: Vec<char> = body[at..digits_end]
                    .iter()
                    .copied()
                    .filter(|k| *k != '{' && *k != '_')
                    .collect();
                push_code_point(&mut text, &digits);
                at = (digits_end + 1).min(body.len());
            }
            '\n' | '\r' => {
                // A backslash before a line break skips the break and the white space after it.
                while body
                    .get(at)
                    .is_some_and(|k| matches!(k, ' ' | '\n' | '\t' | '\r'))
                {
                    at += 1;
                }
            }
            other => text.push(other),
        }
    }
    text
}

fn push_code_point(text: &mut String, digits: &[char]) {
    let digits: String = digits.iter().collect();
    if let Some(character) = u32::from_str_radix(&digits, 16)
        .ok()
        .and_then(char::from_u32)
    {
        text.push(character);
    }
}
