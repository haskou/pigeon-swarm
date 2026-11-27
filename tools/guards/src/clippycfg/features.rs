// SPDX-License-Identifier: AGPL-3.0-only
//! The unstable feature gates of Rust source: a closed allowlist (PS-845, SL-PS845S).
//!
//! The text rule for the identifier `clippy` ([`super::atom`]) allows `#[allow(clippy::x)]`. On a
//! compiler that accepts `#![feature(macro_attr)]` or `#![feature(macro_derive)]`, a `macro_rules!`
//! attribute or derive receives the item it wraps together with that allowed attribute and can split
//! the atom out of it (`#[cfg(not($head))]` with `$head` bound to `clippy`), so the code clippy reads
//! differs from the code the product builds. The atom rule cannot see that, because no `clippy` stands
//! in a place it refuses. What closes it is that no source file may enable a feature gate, except
//! one reviewed row.
//!
//! A feature gate is the meta item `feature(…)` of an attribute, however the attribute is written:
//! `#![feature(x)]`, inside `cfg_attr` at any depth (`#![cfg_attr(all(), feature(x))]`), and with a raw
//! identifier (`r#feature`, which the lexer reports under the same name). `cfg(feature = "x")` and
//! `cfg_attr(feature = "x", …)` are the cargo feature predicate and have no group after the name; an
//! item named `feature` is not inside an attribute. The reading is positive: every `feature(` inside an
//! attribute is a finding unless the file has a row in [`ALLOWED_FEATURE_GATES`] that names every gate it
//! enables.
//!
//! This is the text half of the holder. The environment cannot be read from source: a cargo config
//! `[env] RUSTC_BOOTSTRAP` makes a stable compiler accept `#![feature]` (probed, stable 1.99.1). Two
//! mechanisms in `tools/guards/keylint/lib-holders.sh` hold that by effect: the `cargo-config` stage (cargo
//! decodes the configuration at the repository root and it must be empty; the files themselves are
//! refused by [`super::cargoconfig`]) and the stable clippy runs, which pin `RUSTC_BOOTSTRAP=-1`
//! (`held_stable_clippy`). The nightly keylint workspace holds its gates with `-Zallow-features` (the
//! `held_cargo` function of the same script), whose row is the one below.

use super::Finding;
use crate::lexer::Token;

/// The files that may enable feature gates, and the gates each may enable (paths relative to the
/// repository root; the scan of a workspace member never matches a row). A row is a reviewed change:
/// the gate runs inside a compiler that is not the product's. `tools/guards/keylint/lib-holders.sh` builds the
/// keylint workspace with `-Zallow-features` set to the same row, and a test of the guards compares the
/// two. In the real repository a row whose file no longer enables the gate fails as stale.
pub const ALLOWED_FEATURE_GATES: &[(&str, &[&str])] = &[(
    "tools/guards/keylint/driver/src/main.rs",
    // The driver links the compiler's own crates (`rustc_driver`, `rustc_hir`, ...).
    &["rustc_private"],
)];

/// The gates a file may enable, by its path relative to the repository root.
#[must_use]
pub fn allowed_gates(path: &str) -> &'static [&'static str] {
    ALLOWED_FEATURE_GATES
        .iter()
        .find(|(row, _)| *row == path)
        .map_or(&[], |(_, gates)| gates)
}

/// One `feature(…)` meta item of an attribute: the line of `feature` and the gates it names.
struct Declaration {
    line: usize,
    gates: Vec<String>,
}

/// The gates declared by every attribute of `tokens`, in order.
pub(super) fn declared_gates(tokens: &[Token]) -> Vec<String> {
    declarations(tokens)
        .into_iter()
        .flat_map(|declaration| declaration.gates)
        .collect()
}

/// A finding for every `feature(…)` in an attribute that names a gate outside `allowed`.
pub(super) fn findings(tokens: &[Token], allowed: &[&str]) -> Vec<Finding> {
    declarations(tokens)
        .into_iter()
        .filter(|declaration| {
            declaration.gates.is_empty()
                || declaration
                    .gates
                    .iter()
                    .any(|gate| !allowed.contains(&gate.as_str()))
        })
        .map(|declaration| Finding {
            line: declaration.line,
            detail: format!(
                "the attribute enables the unstable feature gate(s) [{}], which is not a reviewed row of ALLOWED_FEATURE_GATES (tools/guards/src/clippycfg/features.rs): on a compiler that accepts `macro_attr` or `macro_derive`, a macro splits the `clippy` atom out of an allowed lint attribute, so the code clippy reads can differ from the code the product builds",
                declaration.gates.join(", ")
            ),
        })
        .collect()
}

/// Every `feature(…)` that stands inside an attribute bracket (`#[…]` or `#![…]`).
fn declarations(tokens: &[Token]) -> Vec<Declaration> {
    let mut found = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        if let Some(open) = attribute_bracket(tokens, index) {
            let close = matching_close(tokens, open);
            collect(tokens, open + 1, close, &mut found);
            // Attributes nest inside macro calls and bodies; the bracket's contents are covered
            // above, anything after the bracket is read on the next steps.
            index = open + 1;
        } else {
            index += 1;
        }
    }
    found.sort_by_key(|declaration| declaration.line);
    found.dedup_by(|a, b| a.line == b.line && a.gates == b.gates);
    found
}

/// The index of the `[` of an attribute that starts at `index` (`#[` or `#![`).
fn attribute_bracket(tokens: &[Token], index: usize) -> Option<usize> {
    if !tokens[index].is_punct('#') {
        return None;
    }
    let mut next = index + 1;
    if tokens.get(next).is_some_and(|token| token.is_punct('!')) {
        next += 1;
    }
    tokens
        .get(next)
        .is_some_and(|token| token.is_punct('['))
        .then_some(next)
}

/// The index of the delimiter that closes the one at `open` (the end of the tokens if none does).
fn matching_close(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0_usize;
    for (offset, token) in tokens[open..].iter().enumerate() {
        if ['(', '[', '{'].iter().any(|c| token.is_punct(*c)) {
            depth += 1;
        } else if [')', ']', '}'].iter().any(|c| token.is_punct(*c)) {
            depth -= 1;
            if depth == 0 {
                return open + offset;
            }
        }
    }
    tokens.len()
}

/// Adds every `feature ( … )` between `from` and `to` (exclusive) to `found`.
fn collect(tokens: &[Token], from: usize, to: usize, found: &mut Vec<Declaration>) {
    for index in from..to {
        let is_group = tokens
            .get(index + 1)
            .is_some_and(|token| token.is_punct('('));
        if tokens[index].ident() == Some("feature") && is_group {
            let close = matching_close(tokens, index + 1);
            found.push(Declaration {
                line: tokens[index].line,
                gates: gate_names(&tokens[index + 2..close.min(tokens.len())]),
            });
        }
    }
}

/// The first identifier of every comma-separated item of a `feature(…)` group.
fn gate_names(tokens: &[Token]) -> Vec<String> {
    let mut names = Vec::new();
    let mut depth = 0_usize;
    let mut at_item_start = true;
    for token in tokens {
        if ['(', '[', '{'].iter().any(|c| token.is_punct(*c)) {
            depth += 1;
        } else if [')', ']', '}'].iter().any(|c| token.is_punct(*c)) {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && token.is_punct(',') {
            at_item_start = true;
        } else if depth == 0 && at_item_start {
            at_item_start = false;
            if let Some(name) = token.ident() {
                names.push(name.to_owned());
            }
        }
    }
    names
}
