// SPDX-License-Identifier: AGPL-3.0-only
//! The parser pass of the suppression-site rule (PS-833 criterion 1, producer-approved reason: HIR sees
//! only the `cfg` branches the unit compiles; the compiler's lexer is the only compiler data that also
//! covers the dead branches, and the pass can only refuse, never admit).
//!
//! Every row file of the unit's package is lexed into token trees (no module is loaded, no `cfg` is
//! evaluated) and every `allow(...)`, `expect(...)`, `warn(...)` and `force_warn(...)` group is
//! counted, wherever it stands: in plain code, inside a `cfg_attr(...)` argument, in the arguments of a
//! macro invocation or in the body of a `macro_rules!`. The counts go to the unit report; the helper
//! compares them with the pinned site counts. Three more counts refuse outright: an old, bare or group
//! name in a suppression, a suppression inside a macro (a macro can rewrite it), and a guarded lint
//! name anywhere else than in the arguments of an attribute (the Mention form).

use crate::config::Settings;
use crate::keys::Reporter;
use crate::unit::Unit;
use pigeon_keylint_support::suppressions::{LEVEL_ATTRIBUTES, ParsedFile, is_guarded_name};
use rustc_ast::token::{Delimiter, TokenKind};
use rustc_ast::tokenstream::{TokenStream, TokenTree};
use rustc_middle::ty::TyCtxt;
use rustc_span::FileName;
use std::fs;

/// Where in the file the walk is.
#[derive(Clone, Copy)]
struct Place {
    /// Inside a macro invocation or a macro definition.
    in_macro: bool,
    /// Inside the arguments of `deny(...)` or `forbid(...)`, where naming a guarded lint is the rule.
    strict: bool,
}

/// Counts the suppressions of every row file of the unit's package.
pub fn scan(
    tcx: TyCtxt<'_>,
    settings: &Settings,
    unit: &Unit,
    reporter: &mut Reporter<'_>,
) -> Vec<ParsedFile> {
    let mut parsed = Vec::new();
    for file in settings.table.files_of(&unit.package) {
        let path = unit.manifest_directory.join(file);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                reporter.fatal(format!(
                    "keylint: cannot read the row file {}: {error}",
                    path.display()
                ));
                continue;
            }
        };
        let name = FileName::Custom(format!("keylint-row-file:{file}"));
        let stream = match rustc_parse::source_str_to_stream(&tcx.sess.psess, name, text, None) {
            Ok(stream) => stream,
            Err(diagnostics) => {
                for diagnostic in diagnostics {
                    diagnostic.emit();
                }
                reporter.fatal(format!("keylint: the row file {file} cannot be lexed"));
                continue;
            }
        };
        let mut counts = ParsedFile::new(file);
        walk(
            &stream,
            Place {
                in_macro: false,
                strict: false,
            },
            &mut counts,
        );
        parsed.push(counts);
    }
    parsed
}

fn identifier(tree: Option<&&TokenTree>) -> Option<String> {
    match tree {
        Some(TokenTree::Token(token, _)) => match token.kind {
            TokenKind::Ident(name, _) => Some(name.as_str().to_owned()),
            _ => None,
        },
        _ => None,
    }
}

fn is_bang(tree: Option<&&TokenTree>) -> bool {
    matches!(tree, Some(TokenTree::Token(token, _)) if token.kind == TokenKind::Bang)
}

/// True when the group at `trees[index]` holds the arguments of a macro invocation (`name!(...)`), the
/// body of a `macro_rules!` (`macro_rules! name {...}`) or of a `macro` item (`macro name {...}`).
fn opens_a_macro(trees: &[&TokenTree], index: usize) -> bool {
    let before = &trees[..index];
    let last = before.last();
    if is_bang(last) {
        return true;
    }
    let named = identifier(last).is_some();
    let second = before.len().checked_sub(2).and_then(|i| before.get(i));
    let third = before.len().checked_sub(3).and_then(|i| before.get(i));
    named
        && ((is_bang(second) && identifier(third).as_deref() == Some("macro_rules"))
            || identifier(second).as_deref() == Some("macro"))
}

fn walk(stream: &TokenStream, place: Place, counts: &mut ParsedFile) {
    let trees: Vec<&TokenTree> = stream.iter().collect();
    for (index, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Token(token, _) => {
                if let TokenKind::Ident(name, _) = token.kind
                    && is_guarded_name(name.as_str())
                    && !place.strict
                {
                    counts.mentions += 1;
                }
            }
            TokenTree::Delimited(_, _, delimiter, inner) => {
                let before = index.checked_sub(1).and_then(|i| trees.get(i));
                let word = identifier(before);
                let parenthesis = *delimiter == Delimiter::Parenthesis;
                if parenthesis
                    && word
                        .as_deref()
                        .is_some_and(|w| LEVEL_ATTRIBUTES.contains(&w))
                {
                    entries(inner, place.in_macro, counts);
                } else if parenthesis && matches!(word.as_deref(), Some("deny" | "forbid")) {
                    walk(
                        inner,
                        Place {
                            strict: true,
                            ..place
                        },
                        counts,
                    );
                } else {
                    let in_macro = place.in_macro || opens_a_macro(&trees, index);
                    walk(inner, Place { in_macro, ..place }, counts);
                }
            }
        }
    }
}

/// Counts the lint entries of the argument group of one `allow`/`expect`/`warn`/`force_warn`: the
/// comma-separated paths (`reason = "..."` and anything that is not a plain path is no lint).
fn entries(group: &TokenStream, in_macro: bool, counts: &mut ParsedFile) {
    let mut path = String::new();
    let mut plain = true;
    let finish = |path: &mut String, plain: &mut bool, counts: &mut ParsedFile| {
        if *plain && !path.is_empty() {
            counts.record_entry(path, in_macro);
        }
        path.clear();
        *plain = true;
    };
    for tree in group.iter() {
        match tree {
            TokenTree::Token(token, _) => match token.kind {
                TokenKind::Comma => finish(&mut path, &mut plain, counts),
                TokenKind::Ident(name, _) => path.push_str(name.as_str()),
                TokenKind::PathSep => path.push_str("::"),
                _ => plain = false,
            },
            TokenTree::Delimited(..) => plain = false,
        }
    }
    finish(&mut path, &mut plain, counts);
}
