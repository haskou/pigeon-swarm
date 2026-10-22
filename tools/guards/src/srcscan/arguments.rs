// SPDX-License-Identifier: AGPL-3.0-only
//! Reading the arguments of `#[path]` attributes and `include*!` calls.

use super::RefTarget;
use crate::lexer::{Token, TokenKind};

/// The value of a `#[path]` attribute.
pub(super) enum PathValue {
    /// One string literal: its value.
    Literal(String),
    /// Not one string literal (shown as written).
    Unresolvable(String),
}

/// The source text of `tokens`, whitespace collapsed.
pub(super) fn source_text(tokens: &[Token], src: &[char]) -> String {
    let (Some(first), Some(last)) = (tokens.first(), tokens.last()) else {
        return String::new();
    };
    src[first.start..last.end]
        .iter()
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `path = "…"` of an attribute body (`path = …` or `cfg_attr(…, path =
/// …)`), if it has one.
pub(super) fn path_attribute(body: &[Token], src: &[char]) -> Option<PathValue> {
    let first = body.first()?.ident()?;
    if first != "path" && first != "cfg_attr" {
        return None;
    }
    let at = body
        .windows(2)
        .position(|pair| pair[0].ident() == Some("path") && pair[1].is_punct('='))?;
    Some(match body.get(at + 2).map(|token| &token.kind) {
        Some(TokenKind::Str(Some(path))) => PathValue::Literal(path.clone()),
        _ => PathValue::Unresolvable(source_text(body, src)),
    })
}

/// Classifies the argument tokens of an `include*!` call.
pub(super) fn classify_include(argument: &[Token], src: &[char]) -> RefTarget {
    let kinds: Vec<&TokenKind> = argument.iter().map(|token| &token.kind).collect();
    let kinds = match kinds.split_last() {
        Some((TokenKind::Punct(','), rest)) => rest,
        _ => &kinds[..],
    };
    if let [TokenKind::Str(Some(path))] = kinds {
        return RefTarget::Literal(path.clone());
    }
    if let Some(target) = env_concat(kinds) {
        return target;
    }
    RefTarget::Unresolvable(format!(
        "argument `{}` cannot be located by the guard (use a string literal, or concat!(env!(\"CARGO_MANIFEST_DIR\" or \"OUT_DIR\"), \"...\"))",
        source_text(argument, src)
    ))
}

/// `concat!(env!("OUT_DIR" | "CARGO_MANIFEST_DIR"), "<file>")`, with an
/// optional trailing comma inside the `concat!`.
fn env_concat(kinds: &[&TokenKind]) -> Option<RefTarget> {
    let ident = |at: usize, name: &str| matches!(kinds.get(at), Some(TokenKind::Ident { name: found, .. }) if found == name);
    let punct = |at: usize, expected: char| kinds.get(at) == Some(&&TokenKind::Punct(expected));
    let shape = ident(0, "concat")
        && punct(1, '!')
        && punct(2, '(')
        && ident(3, "env")
        && punct(4, '!')
        && punct(5, '(')
        && punct(7, ')')
        && punct(8, ',');
    let closes = (kinds.len() == 11 && punct(10, ')'))
        || (kinds.len() == 12 && punct(10, ',') && punct(11, ')'));
    if !(shape && closes) {
        return None;
    }
    let (Some(TokenKind::Str(Some(variable))), Some(TokenKind::Str(Some(file)))) =
        (kinds.get(6), kinds.get(9))
    else {
        return None;
    };
    match variable.as_str() {
        "OUT_DIR" => Some(RefTarget::OutDir(file.clone())),
        "CARGO_MANIFEST_DIR" => Some(RefTarget::ManifestDir(file.clone())),
        _ => None,
    }
}
