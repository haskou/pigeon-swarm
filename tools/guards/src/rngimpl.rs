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
//!   name), a `quote!` interpolation (`impl #tr for #name`, in the body of a
//!   procedural macro), or a header that never ends (unbalanced or cut-off
//!   source). The guard fails closed on these rather than pass them.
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
//! # Pinned impls
//!
//! A row of [`RNG_IMPL_SITES`] lists the exact implementations its file may
//! hold, each as a trait name and a self type ([`AllowedImpl`]). One row entry
//! allows one `impl`: a second `impl RngCore for AbortingRng` in the same
//! file, an impl of a listed trait for another type, a self type written as a
//! macro fragment (`impl RngCore for $ty`) and a trait the row does not list
//! are all refused. The self type is the tokens after `for`, up to the body or
//! `where`, with the whitespace taken out (`AbortingRng`, `Wrapper<T>`).
//!
//! # Macros, derives and attributes (PS-367)
//!
//! The scan does not expand macros, and decides not to: `cargo expand` is not
//! in the dev image (and installing it needs a Dockerfile change, which forces
//! every agent to rebuild), `rustc -Zunpretty=expanded` needs the nightly
//! switch and a full build of the member with its dependencies, and the guards
//! are a docker-free, per-file, deterministic source scan that runs before any
//! build. Instead the lexical scan closes what it can see, and the rest is
//! closed by who can write it:
//! - a macro defined in a workspace member (a `macro_rules!` with
//!   `#[macro_export]`, in another file or crate, or a `quote!` body of a
//!   procedural macro) is read where it is defined: its tokens hold the
//!   `impl RngCore for $ty`, and that file is not an approved site, so it is
//!   refused there, wherever it is invoked from (fixtures `macro_defs.rs`,
//!   `macro_users.rs`, `derive_source.rs`);
//! - a trait passed as a macro argument to a macro defined elsewhere
//!   (`crate::macros::implement!(RngCore, W)`, `make!(rand_core::CryptoRng)`,
//!   `make!("RngCore")`, `make!("rand_core::RngCore", W)`,
//!   `make!("RngCore + Send", W)`) is refused at the call: any macro
//!   invocation whose arguments hold a name of [`RNG_TRAIT_NAMES`], as an
//!   identifier or as a word of a string literal (the literal is split on
//!   every character that is not a letter, digit or `_`), because the guard
//!   cannot see what the macro writes with it. A bound inside a macro call is
//!   refused as well; write the bound outside the call
//!   (`fixtures/adversarial/rng-impl-escapes`, `macro_arguments.rs`).
//!   Accepted false positives: any string in a macro call or an attribute that
//!   merely mentions a name of the list as a word (`"uses RngCore inside"`,
//!   `#[doc = "RngCore is a trait"]`, a `panic!` message that says
//!   `Generator`) is refused too; reword it or move the text out of the call.
//!   A string with an escape the lexer does not decode (`"\x52ngCore"`) and a
//!   byte string (`b"RngCore"`, `br#"RngCore"#`) are not read at all
//!   (`limits.rs` pins a byte string as a pass);
//! - a derive or attribute macro that names a generator trait
//!   (`#[derive(RngCore)]`, `#[derive(Clone, rand_core::CryptoRng)]`,
//!   `#[cfg_attr(unix, derive(SeedableRng))]`, `#[implement(TryRng)]`) is
//!   refused: any attribute holding such a name or a word of a string
//!   (`derives.rs`);
//! - the `impl` a procedural macro writes with `quote!` is read where it is
//!   written; when the trait is an interpolation (`impl #tr for #name {}`) the
//!   header is refused as unreadable (`derive_source.rs`);
//! - one case that stays open is a macro, derive or attribute from a
//!   dependency outside the workspace that writes the `impl` with the trait
//!   spelled in its own body (`other_crate::make_generators!(Wrapper)`,
//!   `#[derive(DeriveGenerator)]`; `limits.rs` pins it as a pass), and a trait
//!   reached only through a re-export under another name made by a
//!   dependency. The decision is to leave it to dependency review: such a
//!   macro crate needs `rand_core` (or a re-exporter) in its own manifest, so
//!   it shows up as a new package in `Cargo.lock`, which is a shared file
//!   changed only by cards that list it and reviewed by the technical director.
//!   A mechanical closure (refuse a macro or proc-macro package that depends
//!   on `rand_core` in the resolved closure of a product member) needs the
//!   lockfile walk of `transitive.rs`, not a per-file scan: filed as a
//!   follow-up;
//! - the other case that stays open is code generated at build time: a
//!   `build.rs` (or any file) that writes `impl rand_core::RngCore for W {}`
//!   into a string (a plain `fs::write` call, not a macro) and a source file
//!   that `include!`s it from `OUT_DIR`. The text is in no file the scan
//!   reads, and the `include!` names no trait (`limits.rs` pins both as a
//!   pass). It is filed as the follow-up card PS-376.

pub use sites::{AllowedImpl, RNG_IMPL_SITES, RngImplSite, allowed_rng_impls};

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
    /// A trait implementation: the tokens between `impl` and `for` (generics,
    /// then the trait path) and the self type after `for`.
    Trait {
        /// Generics, then the trait path.
        header: &'a [Token],
        /// The type up to the body, a `where` clause or the end of the item.
        self_type: &'a [Token],
    },
    /// The source ended before the header did.
    Unterminated,
}

/// Every refused generator trait implementation of non-test code in `src`,
/// in line order. `allowed` are the implementations the file may hold
/// ([`allowed_rng_impls`]); each entry allows one `impl`.
#[must_use]
pub fn findings(src: &str, allowed: &[AllowedImpl]) -> Vec<RngImplFinding> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let chars: Vec<char> = src.chars().collect();
    let mut claimed = vec![false; allowed.len()];
    let mut out = Vec::new();
    for index in 0..tokens.len() {
        if test.contains(index) {
            continue;
        }
        alias_finding(&tokens, index, &mut out);
        invocations::findings(&tokens, index, &mut out);
        if tokens[index].is_keyword("impl") {
            let site = Site {
                chars: &chars,
                allowed,
            };
            impl_findings(&tokens, index, &site, &mut claimed, &mut out);
        }
    }
    out.sort_by(|a, b| (a.line, &a.detail).cmp(&(b.line, &b.detail)));
    out.dedup();
    out
}

/// The file being scanned: its characters (token positions index into them)
/// and the implementations it may hold.
struct Site<'a> {
    chars: &'a [char],
    allowed: &'a [AllowedImpl],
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
    site: &Site<'_>,
    claimed: &mut [bool],
    out: &mut Vec<RngImplFinding>,
) {
    let line = tokens[impl_index].line;
    match impl_header(tokens, impl_index) {
        Header::NotATraitImpl => {}
        Header::Unterminated => out.push(RngImplFinding {
            line,
            detail: "`impl` header that never ends (cut-off or unbalanced source): the guard cannot see which trait it implements".into(),
        }),
        Header::Trait { header, self_type } => {
            let self_type = self_type_text(site.chars, self_type);
            trait_findings(header, &self_type, site, claimed, out);
        }
    }
}

/// The self type as pinned in [`AllowedImpl::self_type`]: the source text of
/// its tokens, without whitespace or comments.
fn self_type_text(chars: &[char], self_type: &[Token]) -> String {
    self_type
        .iter()
        .flat_map(|token| chars[token.start..token.end].iter())
        .collect()
}

/// The names and unreadable parts at bracket depth zero of `header`, the
/// tokens between `impl` and `for`.
fn trait_findings(
    header: &[Token],
    self_type: &str,
    site: &Site<'_>,
    claimed: &mut [bool],
    out: &mut Vec<RngImplFinding>,
) {
    let mut angle = 0usize;
    for (offset, token) in header.iter().enumerate() {
        match &token.kind {
            TokenKind::Punct('<') => angle += 1,
            TokenKind::Punct('>') if !is_arrow_head(header, offset) => {
                angle = angle.saturating_sub(1);
            }
            TokenKind::Ident { name, .. } if angle == 0 => {
                if RNG_TRAIT_NAMES.contains(&name.as_str()) {
                    refuse_unless_pinned(name, self_type, token.line, site, claimed, out);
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
            TokenKind::Punct('#') if angle == 0 => {
                out.push(unreadable(token.line, "a quote interpolation"));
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

/// Lets an `impl trait_name for self_type` pass when a pinned entry of the
/// site matches and has not been used yet; otherwise reports why not.
fn refuse_unless_pinned(
    trait_name: &str,
    self_type: &str,
    line: usize,
    site: &Site<'_>,
    claimed: &mut [bool],
    out: &mut Vec<RngImplFinding>,
) {
    let matching =
        |entry: &AllowedImpl| entry.trait_name == trait_name && entry.self_type == self_type;
    if let Some(free) = site
        .allowed
        .iter()
        .enumerate()
        .position(|(position, entry)| matching(entry) && !claimed[position])
    {
        claimed[free] = true;
        return;
    }
    let reason = if site.allowed.iter().any(matching) {
        "a second implementation: the approved site pins exactly one of this trait for this type"
            .to_owned()
    } else if site
        .allowed
        .iter()
        .any(|entry| entry.trait_name == trait_name)
    {
        let pinned: Vec<&str> = site
            .allowed
            .iter()
            .filter(|entry| entry.trait_name == trait_name)
            .map(|entry| entry.self_type)
            .collect();
        format!(
            "not for the type the approved site pins ({})",
            pinned.join(", ")
        )
    } else {
        "a hand-written random generator: draw through the aborting path of `pigeon-crypto` instead (ADR 0013 sections 3.1 and 3.6); only the sites of `RNG_IMPL_SITES` may implement one, and only the traits and types they pin".to_owned()
    };
    out.push(RngImplFinding {
        line,
        detail: format!("`impl {trait_name} for {self_type}` is {reason}"),
    });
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
                return Header::Trait {
                    header: &tokens[impl_index + 1..index],
                    self_type: &tokens[index + 1..self_type_end(tokens, index + 1)],
                };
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

/// The index where the self type that starts at `from` ends: at the body, a
/// `where` clause or a `;`, outside any bracket; the end of the source when
/// none follows.
fn self_type_end(tokens: &[Token], from: usize) -> usize {
    let mut angle = 0usize;
    let mut nesting = 0usize;
    let mut index = from;
    while index < tokens.len() {
        let token = &tokens[index];
        let top_level = angle == 0 && nesting == 0;
        match &token.kind {
            TokenKind::Ident { .. } if top_level && token.is_keyword("where") => return index,
            TokenKind::Punct('<') => angle += 1,
            TokenKind::Punct('>') if !is_arrow_head(tokens, index) => {
                angle = angle.saturating_sub(1);
            }
            TokenKind::Punct('(' | '[') => nesting += 1,
            TokenKind::Punct(')' | ']') => nesting = nesting.saturating_sub(1),
            TokenKind::Punct('{' | ';') if top_level => return index,
            TokenKind::Punct('{') => {
                index = group_end(tokens, index);
                continue;
            }
            // Anything else is part of the type.
            TokenKind::Ident { .. }
            | TokenKind::Str(_)
            | TokenKind::OtherLiteral
            | TokenKind::Lifetime
            | TokenKind::Punct(_) => {}
        }
        index += 1;
    }
    tokens.len()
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

mod invocations;
mod sites;

#[cfg(test)]
mod tests;
