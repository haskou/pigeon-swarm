// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a name of `DeviceAuthKey` is the value of a generic binding (see
//! "The type `DeviceAuthKey`" in [`super`]): an associated-type binding
//! (`T: Tr<Out = DeviceAuthKey>`, `Iterator<Item = DeviceAuthKey>`), a
//! generic default (`struct W<T = DeviceAuthKey>`, `trait G<T =
//! DeviceAuthKey>`) or the output of the parenthesized `Fn` sugar
//! (`F: FnOnce() -> DeviceAuthKey`, which binds `Output`). Each gives the
//! type a second name, `T::Out`, `<W as Tr>::Out` or `F::Output`, through
//! which `generate` is reachable while no path names the type.
//!
//! The scan walks back from the name over the tokens of the same type
//! expression, skipping balanced groups, until it leaves the angle group
//! the name is in (a binding when a plain `=` came first), meets the `->` of
//! a return type (a binding when the `(…)` before it follows a `Fn` trait
//! name), or reaches the start of a block or a statement (no binding).

use super::structure::{closes_angle, matching_open_angle};
use crate::lexer::{Token, TokenKind};

/// The parenthesized-sugar traits whose `-> T` binds the `Output` type.
const FN_TRAITS: &[&str] = &[
    "Fn",
    "FnMut",
    "FnOnce",
    "AsyncFn",
    "AsyncFnMut",
    "AsyncFnOnce",
];

/// How a binding names the type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Binding {
    /// After `=` in a generic argument or parameter list.
    Value,
    /// After `->` of the `Fn(…)` sugar.
    FnOutput,
}

/// Whether the name at `index` is in the value of a generic binding.
pub(super) fn binding_around(tokens: &[Token], index: usize) -> Option<Binding> {
    let mut closers: Vec<char> = Vec::new();
    let mut after_equals = false;
    let mut cursor = index;
    while let Some(at) = cursor.checked_sub(1) {
        cursor = at;
        let TokenKind::Punct(character) = tokens[at].kind else {
            continue;
        };
        match character {
            ')' | ']' | '}' => closers.push(character),
            '>' if closes_angle(tokens, at) => closers.push('>'),
            '>' if closers.is_empty() => return arrow(tokens, at),
            '<' => match closers.last() {
                Some('>') => {
                    closers.pop();
                }
                None if after_equals => return Some(Binding::Value),
                Some(_) | None => {}
            },
            '(' | '[' | '{' => {
                if !leave_or_close(&mut closers, character) {
                    if character == '{' {
                        return None;
                    }
                    after_equals = false;
                }
            }
            ';' if closers.is_empty() => return None,
            ',' if closers.is_empty() => after_equals = false,
            '=' if closers.is_empty() && is_plain_equals(tokens, at) => after_equals = true,
            _ => {}
        }
    }
    None
}

/// Closes the group opened by `opener` when its closer is on the stack (a
/// `>` above it is a comparison, not a bracket, and is dropped); `false`
/// when the walk leaves a group it is in.
fn leave_or_close(closers: &mut Vec<char>, opener: char) -> bool {
    let closer = match opener {
        '(' => ')',
        '[' => ']',
        _ => '}',
    };
    while closers.last() == Some(&'>') {
        closers.pop();
    }
    if closers.last() == Some(&closer) {
        closers.pop();
        true
    } else {
        false
    }
}

/// The `>` at `at` is the end of `->` or `=>`, outside any group: a
/// binding when it is the `->` of the `Fn(…)` sugar.
fn arrow(tokens: &[Token], at: usize) -> Option<Binding> {
    let before = at.checked_sub(1).map(|before| &tokens[before])?;
    if !before.is_punct('-') {
        return None;
    }
    let close = at.checked_sub(2)?;
    if !tokens[close].is_punct(')') {
        return None;
    }
    let open = matching_open_paren(tokens, close)?;
    let name = open.checked_sub(1).and_then(|at| tokens[at].ident())?;
    FN_TRAITS.contains(&name).then_some(Binding::FnOutput)
}

/// Index of the `(` that the `)` at `close` closes.
fn matching_open_paren(tokens: &[Token], close: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut cursor = close;
    loop {
        match tokens[cursor].kind {
            TokenKind::Punct(')') => depth += 1,
            TokenKind::Punct('(') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(cursor);
                }
            }
            _ => {}
        }
        cursor = cursor.checked_sub(1)?;
    }
}

/// Whether the `=` at `at` is a binding's `=`: not part of `==`, `!=`,
/// `<=`, `>=`, `=>` or a compound assignment. A `>` right before it that
/// closes generic arguments (`Lend<Out<u8> = DeviceAuthKey>`, a generic
/// associated type) is a bracket, not the first half of `>=` (PS-724
/// review r3).
fn is_plain_equals(tokens: &[Token], at: usize) -> bool {
    let joins = |token: Option<&Token>, characters: &str| {
        token.is_some_and(
            |token| matches!(token.kind, TokenKind::Punct(c) if characters.contains(c)),
        )
    };
    let before = at.checked_sub(1).and_then(|before| tokens.get(before));
    let after_generic_arguments = at
        .checked_sub(1)
        .is_some_and(|close| closes_generic_arguments(tokens, close));
    (after_generic_arguments || !joins(before, "=!<>+-*/%^&|")) && !joins(tokens.get(at + 1), "=>")
}

/// Whether the `>` at `close` ends generic arguments: its `<` follows a name.
fn closes_generic_arguments(tokens: &[Token], close: usize) -> bool {
    closes_angle(tokens, close)
        && matching_open_angle(tokens, close)
            .and_then(|open| open.checked_sub(1))
            .is_some_and(|name| tokens[name].ident().is_some())
}
