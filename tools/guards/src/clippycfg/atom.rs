// SPDX-License-Identifier: AGPL-3.0-only
//! The identifier `clippy` in a token stream, the one thing [`super`] reads from Rust source.
//!
//! The rule is positive: the identifier is allowed in exactly two forms, each a lint or tool path
//! (`clippy`, `::`, another identifier) outside every macro call and every macro definition:
//! - in the lint list of `allow`, `warn`, `deny`, `forbid` or `expect` (`#[allow(clippy::x)]`,
//!   `#![expect(clippy::x, reason = "…")]`), where the level call is an attribute, directly or as
//!   a later argument of `cfg_attr` (itself an attribute);
//! - as the path of a tool attribute (`#[clippy::cognitive_complexity = "30"]`, `#![clippy::msrv]`).
//!
//! Every other occurrence is a finding, wherever it stands: a bare `clippy` can be the predicate of
//! `cfg`, of the first argument of `cfg_attr`, of `cfg!`, of an arm of `cfg_select!` or `cfg_if!`,
//! at any depth of `all`/`any`/`not`, or the key of `clippy = "x"`, and this rule has no list of
//! those places that a new shape could miss.
//!
//! # Why the two forms stop at macros
//!
//! A `macro_rules!` matcher can take a path apart: `($head:ident :: $($rest:tt)*) => { #[cfg($head)]
//! … }` called as `m!(clippy::x)` compiles to `#[cfg(clippy)]` (probed with rustc 1.99.1). The call
//! site is the only place such a macro can read the identifier from, so no `clippy` may stand in the
//! arguments of a call. A macro whose body writes the path itself is just as bad when the call is
//! assembled from substituted tokens (`$m $b (clippy::x)` with `$b` bound to `!`), so no `clippy`
//! may stand in a macro definition either, `macro_rules!` or `macro`, with its attribute and
//! derive rules. An attribute whose arguments hold a lint list (`#[my_attr(allow(clippy::x))]`) is
//! not an attribute position of a level call, so it is refused as well.
//!
//! A macro call is a delimited group that follows `identifier !`; a group inside a group of a call
//! counts as inside it. The raw form `r#clippy` is the same atom (probed), and the lexer reports it
//! under the same name.

use super::Finding;
use crate::lexer::Token;

/// The lint levels whose argument list may name a clippy lint.
const LEVELS: [&str; 5] = ["allow", "warn", "deny", "forbid", "expect"];

/// One open group.
struct Group {
    /// The opening delimiter.
    open: char,
    /// The group is, or lies inside, the arguments of a macro call or a macro definition.
    in_macro: bool,
    /// The identifier directly before the group, for `name(…)`.
    call: Option<String>,
    /// An attribute bracket (`#[` or `#![`) or a level or `cfg_attr` call in attribute position
    /// outside every macro.
    attribute: bool,
    /// The parameter list of a `macro name(…)` item: the group after it is the body.
    macro_parameters: bool,
}

/// Every `clippy` identifier in `tokens` that is not an allowed lint or tool path.
pub(super) fn findings(tokens: &[Token]) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    // The index of the `)` that closed the parameter list of a `macro name(…)` item.
    let mut macro_parameters_end: Option<usize> = None;
    for (index, token) in tokens.iter().enumerate() {
        if let Some(open) = delimiter(token, "([{") {
            let parent = groups.last();
            let macro_header = is_macro_keyword_header(tokens, index);
            let macro_body = index
                .checked_sub(1)
                .is_some_and(|before| macro_parameters_end == Some(before));
            let in_macro = parent.is_some_and(|group| group.in_macro)
                || follows_macro_bang(tokens, index)
                || is_macro_definition(tokens, index)
                || macro_header
                || macro_body;
            let attribute = !in_macro && is_attribute_group(tokens, index, parent);
            groups.push(Group {
                open,
                in_macro,
                call: index
                    .checked_sub(1)
                    .and_then(|before| tokens[before].ident())
                    .map(str::to_owned),
                attribute,
                macro_parameters: macro_header && open == '(',
            });
        } else if delimiter(token, ")]}").is_some() {
            if groups.pop().is_some_and(|group| group.macro_parameters) {
                macro_parameters_end = Some(index);
            }
        } else if token.ident() == Some("clippy") && !allowed(tokens, index, groups.last()) {
            found.push(Finding {
                line: token.line,
                detail: "the identifier `clippy` is not in an allowed place: it is the cfg atom that only a clippy run sets, so it makes code that clippy reads differ from code the product builds; a lint path (`clippy::lint_name`) is allowed only in the lint list of allow, warn, deny, forbid or expect, or as a `#[clippy::tool]` attribute, outside every macro call and macro definition"
                    .to_owned(),
            });
        }
    }
    found
}

fn delimiter(token: &Token, set: &str) -> Option<char> {
    set.chars().find(|candidate| token.is_punct(*candidate))
}

/// True when the group opened at `open` is the argument group of a macro call: `name ! (`. An inner
/// attribute (`#![…]`) has `#` before its `!`, so it is not a call.
fn follows_macro_bang(tokens: &[Token], open: usize) -> bool {
    open >= 2 && tokens[open - 1].is_punct('!') && tokens[open - 2].ident().is_some()
}

/// True when the group opened at `open` is the body of `macro_rules! name`.
fn is_macro_definition(tokens: &[Token], open: usize) -> bool {
    open >= 3
        && tokens[open - 1].ident().is_some()
        && tokens[open - 2].is_punct('!')
        && tokens[open - 3].is_keyword("macro_rules")
}

/// True when the group opened at `open` follows `macro name` (the `macro` item of a nightly
/// compiler): its parameters and its body are macro text.
fn is_macro_keyword_header(tokens: &[Token], open: usize) -> bool {
    open >= 2 && tokens[open - 1].ident().is_some() && tokens[open - 2].is_keyword("macro")
}

/// Whether the group opened at `open` is an attribute bracket, or a call in attribute position
/// (first thing in an attribute bracket, or a later argument of an attribute `cfg_attr`).
fn is_attribute_group(tokens: &[Token], open: usize, parent: Option<&Group>) -> bool {
    if tokens[open].is_punct('[') {
        return starts_attribute(tokens, open);
    }
    let Some(parent) = parent else { return false };
    let first_in_bracket =
        parent.open == '[' && parent.attribute && open >= 2 && tokens[open - 2].is_punct('[');
    let later_in_cfg_attr = parent.open == '('
        && parent.attribute
        && parent.call.as_deref() == Some("cfg_attr")
        && open >= 2
        && tokens[open - 2].is_punct(',');
    tokens[open].is_punct('(') && (first_in_bracket || later_in_cfg_attr)
}

/// True when the bracket at `open` is written `#[` or `#![`.
fn starts_attribute(tokens: &[Token], open: usize) -> bool {
    let hash = |index: usize| tokens.get(index).is_some_and(|token| token.is_punct('#'));
    (open >= 1 && hash(open - 1)) || (open >= 2 && tokens[open - 1].is_punct('!') && hash(open - 2))
}

/// Whether the `clippy` at `index` is one of the two allowed forms.
fn allowed(tokens: &[Token], index: usize, innermost: Option<&Group>) -> bool {
    let path = tokens.get(index + 1).is_some_and(|k| k.is_punct(':'))
        && tokens.get(index + 2).is_some_and(|k| k.is_punct(':'))
        && tokens.get(index + 3).is_some_and(|k| k.ident().is_some());
    let Some(group) = innermost else { return false };
    if !path || group.in_macro {
        return false;
    }
    let lint_list = group.open == '('
        && group.attribute
        && group
            .call
            .as_deref()
            .is_some_and(|name| LEVELS.contains(&name))
        && at_list_item_start(tokens, index);
    let tool_attribute =
        group.open == '[' && group.attribute && index >= 1 && tokens[index - 1].is_punct('[');
    lint_list || tool_attribute
}

/// True when the path at `index` starts an item of a list: after `(` or `,`, with an optional
/// leading `::`.
fn at_list_item_start(tokens: &[Token], index: usize) -> bool {
    let mut before = index;
    if before >= 2 && tokens[before - 1].is_punct(':') && tokens[before - 2].is_punct(':') {
        before -= 2;
    }
    before >= 1 && (tokens[before - 1].is_punct('(') || tokens[before - 1].is_punct(','))
}
