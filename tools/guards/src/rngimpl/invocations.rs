// SPDX-License-Identifier: AGPL-3.0-only
//! The macro, derive and attribute half of the generator-trait rule (PS-367,
//! see "Macros, derives and attributes" in [`super`]): an `impl` that a macro
//! writes is not in this file's tokens, so the guard refuses the places that
//! hand a generator trait name to code it cannot read.
//!
//! - a macro invocation `path::name!(…)`, `name![…]` or `name!{…}` whose
//!   arguments hold a name of [`super::RNG_TRAIT_NAMES`] as an identifier
//!   (`implement!(RngCore, W)`, `implement!(rand_core::CryptoRng, W)`) or as
//!   a word of a string literal (`implement!("RngCore")`,
//!   `implement!("rand_core::RngCore", W)`, `implement!("RngCore + Send", W)`),
//!   at any depth;
//! - an attribute `#[…]` or `#![…]` holding such a name or string, which
//!   covers `#[derive(RngCore)]`, `#[cfg_attr(unix, derive(SeedableRng))]` and
//!   an attribute macro `#[implement(TryRng)]`.
//!
//! A macro definition (`macro_rules! name { … }`) is not an invocation: its
//! body is plain tokens of the file and the `impl` scan reads it.

use super::{RNG_TRAIT_NAMES, RngImplFinding};
use crate::lexer::{Token, TokenKind, group_end};

/// Words that can stand before a `!` that is a negation, not a macro call
/// (`if !(a && b)`). They are keywords, so none can be a macro name; a word
/// missing here only makes the guard refuse a negated group that holds a
/// generator trait name, never miss a macro call.
const KEYWORDS_BEFORE_NEGATION: &[&str] = &[
    "if", "else", "while", "match", "return", "in", "break", "continue", "yield", "as", "let",
    "loop", "unsafe", "async", "move", "mut", "ref", "where", "impl", "dyn", "const", "static",
    "fn", "use", "mod", "pub", "struct", "enum", "type", "trait", "union", "for", "await",
];

/// Reports, for the token at `index`, the invocation or attribute that starts
/// there and hands a generator trait name to code the guard cannot read.
pub(super) fn findings(tokens: &[Token], index: usize, out: &mut Vec<RngImplFinding>) {
    if let Some((open, kind)) = group_after(tokens, index) {
        report_names(tokens, open, kind, out);
    }
}

/// What opened the group whose arguments are scanned.
#[derive(Clone, Copy)]
enum Opener {
    /// A macro invocation; the name is the macro's.
    Invocation(usize),
    /// An attribute `#[…]` or `#![…]`.
    Attribute,
}

/// The index of the `(`, `[` or `{` that opens the arguments of a macro
/// invocation or the body of an attribute starting at `index`.
fn group_after(tokens: &[Token], index: usize) -> Option<(usize, Opener)> {
    let token = &tokens[index];
    if token.is_punct('#') {
        let bracket = if tokens.get(index + 1).is_some_and(|t| t.is_punct('!')) {
            index + 2
        } else {
            index + 1
        };
        return tokens
            .get(bracket)
            .filter(|t| t.is_punct('['))
            .map(|_| (bracket, Opener::Attribute));
    }
    let name = token.ident()?;
    let is_call = tokens.get(index + 1).is_some_and(|t| t.is_punct('!'))
        && tokens
            .get(index + 2)
            .is_some_and(|t| matches!(t.kind, TokenKind::Punct('(' | '[' | '{')));
    let negation = !matches!(token.kind, TokenKind::Ident { raw: true, .. })
        && KEYWORDS_BEFORE_NEGATION.contains(&name);
    (is_call && !negation).then_some((index + 2, Opener::Invocation(index)))
}

/// Reports every generator trait name in the group opened at `open`: each
/// identifier, and each word of a string literal (the literal is split on
/// every character that cannot be part of an identifier, so
/// `"rand_core::RngCore"` and `"RngCore + Send"` are caught, and so is any
/// text that merely mentions a trait: an accepted false positive).
fn report_names(tokens: &[Token], open: usize, opener: Opener, out: &mut Vec<RngImplFinding>) {
    let close = group_end(tokens, open);
    for token in &tokens[open..close] {
        match &token.kind {
            TokenKind::Ident { name, .. } => report_if_trait(name, token.line, tokens, opener, out),
            TokenKind::Str(Some(text)) => {
                for word in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                    report_if_trait(word, token.line, tokens, opener, out);
                }
            }
            TokenKind::Str(None)
            | TokenKind::OtherLiteral
            | TokenKind::Lifetime
            | TokenKind::Punct(_) => {}
        }
    }
}

/// Pushes a finding when `word` is a name of [`RNG_TRAIT_NAMES`].
fn report_if_trait(
    word: &str,
    line: usize,
    tokens: &[Token],
    opener: Opener,
    out: &mut Vec<RngImplFinding>,
) {
    if RNG_TRAIT_NAMES.contains(&word) {
        out.push(RngImplFinding {
            line,
            detail: detail(tokens, opener, word),
        });
    }
}

/// The message for `name` found in the arguments of `opener`.
fn detail(tokens: &[Token], opener: Opener, name: &str) -> String {
    match opener {
        Opener::Invocation(at) => {
            let macro_name = tokens[at].ident().unwrap_or("?");
            format!(
                "`{name}` is passed to the macro `{macro_name}!`: the guard does not expand macros, so it cannot see whether the macro writes an `impl {name} for …` (ADR 0013 section 3.8 rule 8); write the `impl` out where the guard reads it, or keep the trait name out of the macro call"
            )
        }
        Opener::Attribute => format!(
            "`{name}` is named in an attribute (a derive or an attribute macro): the guard does not expand them, so it cannot see whether the macro writes an `impl {name} for …` (ADR 0013 section 3.8 rule 8); write the `impl` out where the guard reads it"
        ),
    }
}
