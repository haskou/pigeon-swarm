// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::RngImpl`](crate::Rule::RngImpl) (PS-243, ADR 0013 section 3.1 rule 2
//! and section 3.6): no hand-written random-number-generator trait
//! implementation in product code. A generator written by hand is user-space
//! generator state or a stand-in source, which is exactly what the
//! operating-system-only draw path of ADR 0013 rules out; the one generator
//! adapter the ADRs approve, and the throwaway controls, are listed in
//! [`RNG_IMPL_SITES`].
//!
//! Reported, on the code left after comments (string literals are tokens, so
//! their text never matches), in every non-test file of every member:
//! - an `impl` whose trait path names one of [`RNG_TRAIT_NAMES`], whatever
//!   the spelling: `impl RngCore for X`, `unsafe impl`, a qualified path
//!   (`rand_core::RngCore`, `::rand_core::RngCore`, `$crate::RngCore`), a
//!   re-export through a local module (the last segment is still the trait),
//!   generics and bounds (`impl<T: Bound> RngCore for W<T>`), a nested module
//!   or function body, and an `impl` written inside a `macro_rules!` body
//!   (its tokens are in the same file);
//! - a `use … Trait as Alias` of any of those names (`as _` is fine, it binds
//!   nothing). The guard does not resolve imports, so it refuses the rename
//!   itself: that closes `use … as R; impl R for X`, in the same file and in
//!   another file of the crate (`pub use … as R;` here, `impl crate::R for X`
//!   there);
//! - an `impl` header whose trait is not a plain path, so the guard cannot
//!   see which trait it implements: a macro fragment (`impl $trait for $ty`;
//!   `$crate` is fine), a bracket or parenthesis group (a `paste!`-built
//!   name), or a header that never ends (unbalanced or cut-off source). The
//!   guard fails closed on these rather than pass them.
//!
//! Matching is by name, not by resolution: a local trait that happens to be
//! called `Rng` is refused too; rename it. An inherent `impl`, an `impl` of
//! any other trait, a bound (`T: RngCore`), `impl Trait` in argument or
//! return position and `dyn RngCore` are not implementations and are fine.
//!
//! # What counts as test code
//!
//! Exactly what [`crate::testcode`] and [`crate::scope`] already treat as
//! test code for the other source rules, so the rules cannot disagree:
//! - the syntax under an outer `#[cfg(test)]` (exactly that attribute; `cfg(all(test, …))`,
//!   `cfg_attr(…)`, `cfg(not(test))` and a bare `#[test]` function outside a
//!   `#[cfg(test)]` item are normal code);
//! - a file with `#![cfg(test)]` among its leading inner attributes;
//! - a file the caller marks test-only: the root of a `test` target, any file
//!   under the crate's `tests/` directory, and a file reached only through
//!   `#[cfg(test)] mod name;`.
//!
//! `examples/` and `benches/` are product code here, and so is anything behind
//! a Cargo feature such as `test-support`.
//!
//! # Known limitations
//!
//! The scan is lexical and does not expand macros. It cannot see an `impl`
//! that a macro defined in another file or crate writes (`other::make_rng!(W);`
//! where the macro body holds `impl RngCore for $ty`), a `#[derive]` of a
//! dependency's procedural macro that emits one, or a trait reached only
//! through a re-export under another name made by a dependency. Every macro
//! body in the crate's own files is read, since its tokens are in the file.
//! These are pinned as passes in `fixtures/adversarial/rng-impl-escapes`;
//! closing them needs macro expansion or a compiler oracle (follow-up
//! fixture card).

use crate::lexer::{Token, TokenKind, tokens};
use crate::testcode::test_code;

/// The traits a hand-written generator implements, by name: the six of card
/// PS-243 (`rand_core` 0.6 `RngCore`, `CryptoRng`, `SeedableRng`,
/// `block::BlockRngCore`; 0.9 adds `TryRngCore` and `TryCryptoRng`), and the
/// names the series after them use for the same job, read from the sources in
/// the cargo registry: `rand_core` 0.10.1 renames the fallible core trait to
/// `TryRng` and the infallible one to `Rng` (`RngCore` and `TryRngCore` stay
/// as deprecated aliases), and turns `BlockRngCore` into `Generator`;
/// `rand_core` 0.9 has the marker `block::CryptoBlockRng` and 0.6 the marker
/// `CryptoRngCore`. The workspace is on `rand` 0.10 (and `pigeon-crypto` on
/// 0.9), so without the 0.10 names the rule would pass the generator the
/// products actually use.
pub const RNG_TRAIT_NAMES: &[&str] = &[
    "RngCore",
    "TryRngCore",
    "CryptoRng",
    "TryCryptoRng",
    "SeedableRng",
    "BlockRngCore",
    "TryRng",
    "Rng",
    "Generator",
    "CryptoBlockRng",
    "CryptoRngCore",
];

/// A file that may hold a hand-written generator trait implementation, and
/// which traits it may implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngImplSite {
    /// The workspace crate.
    pub crate_name: &'static str,
    /// The file, relative to the crate directory, with `/` separators.
    pub file: &'static str,
    /// The names of [`RNG_TRAIT_NAMES`] the file may implement.
    pub traits: &'static [&'static str],
    /// Why the file is excused, with the ADR or card that says so.
    pub reason: &'static str,
}

/// The files that may implement a generator trait. Every entry is backed by
/// an ADR; `tests/rng_impls.rs` fails when a file or an implementation
/// vanishes, so the table cannot go stale. Aliases, macro fragments and
/// unparseable headers are refused even here.
pub const RNG_IMPL_SITES: &[RngImplSite] = &[
    RngImplSite {
        crate_name: "pigeon-crypto",
        file: "src/random.rs",
        traits: &["RngCore", "CryptoRng"],
        reason: "AbortingRng, the one crate-private draw path handed to libsignal (ADR 0013 sections 3.5 and 3.6)",
    },
    RngImplSite {
        crate_name: "pigeon-crypto",
        file: "src/identity_pq.rs",
        traits: &["TryRng", "TryCryptoRng"],
        reason: "OneShotBlock, the one-shot randomness of ML-DSA signing, one 32-byte block drawn through the aborting path (ADR 0012 section 2.8 condition 4, ADR 0013 row 21)",
    },
    RngImplSite {
        crate_name: "pigeon-crypto",
        file: "examples/forbidden_ml_dsa_calls.rs",
        traits: &["TryRng", "TryCryptoRng"],
        reason: "a stand-in generator in a lint negative control that needs the `lint-negative-controls` feature and is never run (ADR 0012 section 2.8 condition 6, PS-265)",
    },
];

/// The traits `file` of `crate_name` may implement, or an empty list when it
/// is not an approved site. `file` is relative to the crate directory.
#[must_use]
pub fn allowed_rng_traits(crate_name: &str, file: &str) -> &'static [&'static str] {
    RNG_IMPL_SITES
        .iter()
        .find(|site| site.crate_name == crate_name && site.file == file)
        .map_or(&[], |site| site.traits)
}

/// One refused `impl` or alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RngImplFinding {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub detail: String,
}

/// What the trait part of an `impl` header turned out to be.
enum Header<'a> {
    /// Not a trait implementation: an inherent `impl`, or an `impl Trait`
    /// type in some other position.
    NotATraitImpl,
    /// The tokens between `impl` and `for`: generics, then the trait path.
    Trait(&'a [Token]),
    /// The source ended before the header did.
    Unterminated,
}

/// Every refused generator trait implementation of non-test code in `src`,
/// in line order. `allowed` are the names of [`RNG_TRAIT_NAMES`] the file may
/// implement ([`allowed_rng_traits`]).
#[must_use]
pub fn findings(src: &str, allowed: &[&str]) -> Vec<RngImplFinding> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let mut out = Vec::new();
    for index in 0..tokens.len() {
        if test.contains(index) {
            continue;
        }
        alias_finding(&tokens, index, &mut out);
        if tokens[index].is_keyword("impl") {
            impl_findings(&tokens, index, allowed, &mut out);
        }
    }
    out.sort_by(|a, b| (a.line, &a.detail).cmp(&(b.line, &b.detail)));
    out.dedup();
    out
}

/// Reports `Trait as Alias` when `Trait` is in [`RNG_TRAIT_NAMES`].
fn alias_finding(tokens: &[Token], index: usize, out: &mut Vec<RngImplFinding>) {
    let Some(name) = tokens[index].ident() else {
        return;
    };
    if !RNG_TRAIT_NAMES.contains(&name)
        || !tokens.get(index + 1).is_some_and(|t| t.is_keyword("as"))
    {
        return;
    }
    let Some(alias) = tokens.get(index + 2).and_then(Token::ident) else {
        return;
    };
    if alias != "_" {
        out.push(RngImplFinding {
            line: tokens[index].line,
            detail: format!(
                "`{name} as {alias}` renames a generator trait: the guard does not follow aliases, so an `impl {alias} for …` could not be seen (write `{name}` out, or `as _`)"
            ),
        });
    }
}

/// Reports the generator trait the `impl` at `impl_index` implements, or why
/// the guard cannot tell.
fn impl_findings(
    tokens: &[Token],
    impl_index: usize,
    allowed: &[&str],
    out: &mut Vec<RngImplFinding>,
) {
    let line = tokens[impl_index].line;
    match impl_header(tokens, impl_index) {
        Header::NotATraitImpl => {}
        Header::Unterminated => out.push(RngImplFinding {
            line,
            detail: "`impl` header that never ends (cut-off or unbalanced source): the guard cannot see which trait it implements".into(),
        }),
        Header::Trait(header) => trait_findings(header, allowed, out),
    }
}

/// The names and unreadable parts at bracket depth zero of `header`, the
/// tokens between `impl` and `for`.
fn trait_findings(header: &[Token], allowed: &[&str], out: &mut Vec<RngImplFinding>) {
    let mut angle = 0usize;
    for (offset, token) in header.iter().enumerate() {
        match &token.kind {
            TokenKind::Punct('<') => angle += 1,
            TokenKind::Punct('>') if !is_arrow_head(header, offset) => {
                angle = angle.saturating_sub(1);
            }
            TokenKind::Ident { name, .. } if angle == 0 => {
                if RNG_TRAIT_NAMES.contains(&name.as_str()) && !allowed.contains(&name.as_str()) {
                    out.push(RngImplFinding {
                        line: token.line,
                        detail: format!(
                            "`impl {name} for …` is a hand-written random generator: draw through the aborting path of `pigeon-crypto` instead (ADR 0013 sections 3.1 and 3.6); only the sites of `RNG_IMPL_SITES` may implement one"
                        ),
                    });
                }
            }
            TokenKind::Punct('$') if angle == 0 => {
                let is_crate = header
                    .get(offset + 1)
                    .is_some_and(|next| next.is_keyword("crate"));
                if !is_crate {
                    out.push(unreadable(token.line, "a macro fragment"));
                }
            }
            TokenKind::Punct('(' | '[') if angle == 0 => {
                out.push(unreadable(token.line, "a bracket group"));
            }
            // Everything else inside a trait path carries no trait name at
            // depth zero: separators, lifetimes, literals, other punctuation,
            // and any token inside `<…>` (generic arguments are not the trait).
            TokenKind::Ident { .. }
            | TokenKind::Str(_)
            | TokenKind::OtherLiteral
            | TokenKind::Lifetime
            | TokenKind::Punct(_) => {}
        }
    }
}

/// The finding for a trait position the guard cannot read.
fn unreadable(line: usize, what: &str) -> RngImplFinding {
    RngImplFinding {
        line,
        detail: format!(
            "the trait of this `impl` is {what}, not a plain path: the guard cannot see whether it is a generator trait (write the trait out)"
        ),
    }
}

/// Splits the `impl` at `impl_index`: finds the `for` of `impl … for Type`
/// at depth zero, or the end of the header when there is none.
fn impl_header(tokens: &[Token], impl_index: usize) -> Header<'_> {
    let mut angle = 0usize;
    let mut nesting = 0usize;
    let mut index = impl_index + 1;
    while index < tokens.len() {
        let token = &tokens[index];
        let top_level = angle == 0 && nesting == 0;
        match &token.kind {
            TokenKind::Ident { .. } if top_level && token.is_keyword("for") => {
                return Header::Trait(&tokens[impl_index + 1..index]);
            }
            TokenKind::Ident { .. } if top_level && token.is_keyword("where") => {
                return Header::NotATraitImpl;
            }
            TokenKind::Punct('<') => angle += 1,
            TokenKind::Punct('>') if !is_arrow_head(tokens, index) => {
                if angle == 0 {
                    return Header::NotATraitImpl;
                }
                angle -= 1;
            }
            TokenKind::Punct('(' | '[') => nesting += 1,
            TokenKind::Punct(')' | ']') => {
                if nesting == 0 {
                    return Header::NotATraitImpl;
                }
                nesting -= 1;
            }
            TokenKind::Punct('{') => {
                if top_level {
                    return Header::NotATraitImpl;
                }
                // A const argument (`Foo<{ N + 1 }>`): skip the block whole.
                index = group_end(tokens, index);
                continue;
            }
            TokenKind::Punct('}') => return Header::NotATraitImpl,
            TokenKind::Punct(';' | ',' | '=' | '|') if top_level => return Header::NotATraitImpl,
            // Anything else continues the header.
            TokenKind::Ident { .. }
            | TokenKind::Str(_)
            | TokenKind::OtherLiteral
            | TokenKind::Lifetime
            | TokenKind::Punct(_) => {}
        }
        index += 1;
    }
    Header::Unterminated
}

/// Whether the `>` at `index` is the head of `->` (or `=>`).
fn is_arrow_head(tokens: &[Token], index: usize) -> bool {
    index > 0
        && tokens[index - 1].end == tokens[index].start
        && (tokens[index - 1].is_punct('-') || tokens[index - 1].is_punct('='))
}

/// The index just after the bracket group opened at `open`.
fn group_end(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        match token.kind {
            TokenKind::Punct('(' | '[' | '{') => depth += 1,
            TokenKind::Punct(')' | ']' | '}') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

#[cfg(test)]
mod tests;
