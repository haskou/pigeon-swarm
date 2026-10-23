// SPDX-License-Identifier: AGPL-3.0-only
//! Finds randomness that is not the OS CSPRNG in non-test Rust code (ADR
//! 0001 rule 9, amendment A3; PS-130, PS-146, PS-236): in every crate, a
//! random value with a security role comes from the OS generator of the
//! crate's `rand` series (`rand::rngs::SysRng`; `rngs::OsRng` of `rand` 0.9
//! in `pigeon-crypto`), never from `ThreadRng`, `rand::rng()`,
//! `rand::random()`, a non-cryptographic generator or a seeded generator.
//! The [`Policy`] says which series a crate is on. `pigeon-crypto` is scanned
//! like the rest, with one difference: no allow comment is accepted there
//! (every random value of that crate has a security role).
//!
//! Reported, on the code left after comments (string literals are tokens,
//! so their text never matches):
//! - any identifier of [`THREAD_RNG_NAMES`] (`ThreadRng`, `thread_rng`),
//!   whatever path or import it comes through;
//! - a path that starts at a name of the `rand` crate (`rand` or a
//!   manifest alias; also `::rand` and `dep::rand`, a re-export) and has a
//!   segment of [`THREAD_RNG_FUNCTIONS`] (`rand::random()`,
//!   `rand::rng()`, `rand::random_range(…)`, `rand::Rng::random(…)`);
//! - in a `use` that names the `rand` crate: an imported function of
//!   [`THREAD_RNG_FUNCTIONS`], a glob `*` and an alias `as name` (`as _` is
//!   fine). The guard does not resolve imports, so it refuses the forms that
//!   would hide a later bare `random()` or `r::random()` behind another
//!   name: fail closed. So is `extern crate rand as name;`.
//!
//! Also reported (PS-146), by name wherever it appears in code:
//! - a generator that is not the OS CSPRNG whatever its seed: `SmallRng`
//!   and the `Xoshiro*`, `Xoroshiro*`, `Pcg*`, `Lcg*`, `Mcg*` and `XorShift*`
//!   families ([`NON_OS_RNG_NAMES`], [`NON_OS_RNG_PREFIXES`]);
//! - a seeded `StdRng` or `ChaCha*Rng`, through its constructors, which are
//!   matched by name so aliases and generic `SeedableRng` code are covered:
//!   `seed_from_u64`, `from_seed` and `deserialize_state`
//!   ([`SEED_CONSTRUCTORS`]), and `from_rng` / `try_from_rng`
//!   ([`FROM_RNG_CONSTRUCTORS`]) unless the argument list is exactly
//!   `&mut SysRng` or `&mut [::]rand::rngs::SysRng` (a block, an `if`, any
//!   other expression is refused), or the call is not a plain call
//!   (`.map(StdRng::from_rng)`: fail closed). Because the exact form is the
//!   only proof, any definition, alias or binding of the name `SysRng`
//!   (`struct`, `use … as SysRng`, a parameter, a `let`) is refused too.
//!   `StdRng::try_from_rng(&mut SysRng)` and mentions of the types in
//!   signatures are fine, since a type alone seeds nothing.
//!
//! Items under `#[cfg(test)]` are skipped ([`crate::testcode`]); whole
//! test-only files are skipped by the caller.
//!
//! A use is allowed when the line right before it is a line comment
//! `// pigeon-guards: allow(non-security-random): <reason>` (see
//! [`NON_SECURITY_RANDOM_ALLOW`]); the reason must contain a letter. Every
//! line comment that starts with `pigeon-guards:` must be exactly that
//! directive, and every directive must allow something on its next line:
//! a malformed or unused one is reported, so a stale allow cannot linger.
//!
//! # Known limitations
//!
//! The scan is lexical. It cannot see a forbidden name built by a macro
//! (`paste!`, `concat_idents!`, or a `macro_rules!` that pastes a name
//! from a fragment: `rand::$f()` is only a call on the line of the
//! `macro_rules!` body and the guard does not expand the invocation), a
//! `ThreadRng` reached through a
//! dependency's own wrapper function, or a use of an import alias made in
//! another file of the crate: `pub use rand as r;` is reported in the file
//! that makes it, but `crate::alias::r::random()` in a second file is not.
//! These are pinned by fixtures (`paste-built-rand-path`,
//! `macro-rules-rand-path`, `cross-file-rand-alias` in
//! `fixtures/adversarial/`). The first two are partly closed: the
//! `macro_rules!` fixture is caught where the macro body names `rand::`
//! followed by `$`, see `path_hit`; a crate path handed in as a fragment
//! (`$krate::random()`) is not.

use crate::lexer::{Token, TokenKind, strip_comments, tokens};
use crate::rules::{
    CRYPTO_OS_RNG_SOURCE, FROM_RNG_CONSTRUCTORS, NON_OS_RNG_NAMES, NON_OS_RNG_PREFIXES,
    NON_SECURITY_RANDOM_ALLOW, OS_RNG_SOURCE, SEED_CONSTRUCTORS, THREAD_RNG_FUNCTIONS,
    THREAD_RNG_NAMES,
};
use crate::testcode::test_code;
use std::collections::BTreeMap;

/// One problem found in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RandFinding {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub detail: String,
}

/// What the scan of one crate accepts, by the `rand` series the crate names
/// (ADR 0001 rule 9, amendment A3). Every crate is scanned; only these
/// three facts differ.
#[derive(Debug, Clone, Copy)]
pub struct Policy<'a> {
    /// The names under which the crate reaches the `rand` crate (see
    /// `deps::rand_crate_names`).
    pub rand_names: &'a [String],
    /// The OS CSPRNG type of the crate's `rand` series: the one argument
    /// that proves a `from_rng` / `try_from_rng` seed comes from the OS, and
    /// a name the crate may not define, alias or bind.
    pub os_source: &'a str,
    /// The name of the `rand` crate in the crate's own manifest, used in
    /// messages (`rand`, or `rand09` in `pigeon-crypto`).
    pub os_crate: &'a str,
    /// Whether an `allow(non-security-random)` comment may excuse a use.
    pub allow_comments: bool,
}

impl<'a> Policy<'a> {
    /// The policy of a crate on `rand` 0.10: the OS generator is
    /// `rand::rngs::SysRng` and a use with no security role may carry an
    /// allow comment.
    #[must_use]
    pub fn product(rand_names: &'a [String]) -> Self {
        Self {
            rand_names,
            os_source: OS_RNG_SOURCE,
            os_crate: "rand",
            allow_comments: true,
        }
    }

    /// The policy of `pigeon-crypto` on `rand` 0.9: the OS generator is
    /// `rand09::rngs::OsRng`, and no allow comment is accepted because every
    /// random value in that crate has a security role.
    #[must_use]
    pub fn crypto(rand_names: &'a [String]) -> Self {
        Self {
            rand_names,
            os_source: CRYPTO_OS_RNG_SOURCE,
            os_crate: "rand09",
            allow_comments: false,
        }
    }
}

/// A use of `ThreadRng` randomness before allow comments are applied.
struct Hit {
    line: usize,
    what: String,
}

/// Every unallowed `ThreadRng` use and every malformed or unused allow
/// comment of `src` under `policy`, in line order.
#[must_use]
pub fn findings(src: &str, policy: &Policy<'_>) -> Vec<RandFinding> {
    let hits = hits(src, policy);
    let mut directives = directives(src, policy.allow_comments);
    let mut out = Vec::new();
    for hit in hits {
        let allowed = hit.line > 1
            && directives
                .get_mut(&(hit.line - 1))
                .is_some_and(|directive| match directive {
                    Directive::Allow { used } => {
                        *used = true;
                        true
                    }
                    Directive::Malformed(_) => false,
                });
        if !allowed {
            out.push(RandFinding {
                line: hit.line,
                detail: format!("{} ({})", hit.what, advice(policy)),
            });
        }
    }
    for (line, directive) in directives {
        match directive {
            Directive::Allow { used: true } => {}
            Directive::Allow { used: false } => out.push(RandFinding {
                line,
                detail: "allow(non-security-random) comment with no flagged random-number use on the next line (remove it)".into(),
            }),
            Directive::Malformed(reason) => out.push(RandFinding { line, detail: reason }),
        }
    }
    out.sort_by(|a, b| (a.line, &a.detail).cmp(&(b.line, &b.detail)));
    out.dedup();
    out
}

/// What to do about a finding, by `policy`.
fn advice(policy: &Policy<'_>) -> String {
    let source = format!("{}::rngs::{}", policy.os_crate, policy.os_source);
    if policy.allow_comments {
        format!(
            "ADR 0001 rule 9: security-role randomness comes from the OS CSPRNG, `{source}`; if this value has no security role, put `// {NON_SECURITY_RANDOM_ALLOW} <reason>` on the line before"
        )
    } else {
        format!(
            "ADR 0001 rule 9: security-role randomness comes from the OS CSPRNG, `{source}`; pigeon-crypto accepts no allow comment, every value there has a security role"
        )
    }
}

/// The `ThreadRng` uses of non-test code, before allow comments.
fn hits(src: &str, policy: &Policy<'_>) -> Vec<Hit> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let is_rand = |token: &Token| {
        token
            .ident()
            .is_some_and(|name| policy.rand_names.iter().any(|rand| rand == name))
    };
    let variants = os_source_variants(&tokens, policy.os_source);
    let mut out = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        if test.contains(index) {
            index += 1;
            continue;
        }
        let token = &tokens[index];
        if variants.contains(&index) {
            out.push(binding_hit(token.line, policy));
        }
        if token.is_keyword("use") {
            let end = statement_end(&tokens, index);
            if tokens[index..end].iter().any(is_rand) {
                use_hits(&tokens[index..end], &is_rand, &mut out);
            } else {
                name_hits(&tokens[index..end], &mut out);
            }
            for position in index..end {
                sys_rng_binding_hits(&tokens, position, policy, &mut out);
            }
            index = end;
            continue;
        }
        if token.is_keyword("extern")
            && tokens
                .get(index + 1)
                .is_some_and(|next| next.is_keyword("crate"))
            && tokens.get(index + 2).is_some_and(is_rand)
            && tokens
                .get(index + 3)
                .is_some_and(|next| next.is_keyword("as"))
        {
            out.push(Hit {
                line: token.line,
                what: "`extern crate rand as …`: the guard does not follow crate aliases".into(),
            });
        }
        name_hits(std::slice::from_ref(token), &mut out);
        constructor_hits(&tokens, index, policy, &mut out);
        sys_rng_binding_hits(&tokens, index, policy, &mut out);
        if is_rand(token) && is_path_separator(&tokens, index + 1) {
            path_hit(&tokens, index, &mut out);
        }
        index += 1;
    }
    out
}

/// Reports every identifier of [`THREAD_RNG_NAMES`] and every generator
/// that is not the OS CSPRNG ([`is_non_os_rng`]) in `tokens`.
fn name_hits(tokens: &[Token], out: &mut Vec<Hit>) {
    for token in tokens {
        let Some(name) = token.ident() else {
            continue;
        };
        if THREAD_RNG_NAMES.contains(&name) {
            out.push(Hit {
                line: token.line,
                what: format!("`{name}` draws from `ThreadRng`"),
            });
        } else if is_non_os_rng(name) {
            out.push(Hit {
                line: token.line,
                what: format!("`{name}` is a non-cryptographic generator, not the OS CSPRNG"),
            });
        }
    }
}

/// Whether `name` is `SmallRng` or a member of a family of
/// [`NON_OS_RNG_PREFIXES`].
fn is_non_os_rng(name: &str) -> bool {
    NON_OS_RNG_NAMES.contains(&name)
        || NON_OS_RNG_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Reports the `SeedableRng` constructor called at `index`, if it is one
/// whose seed the guard cannot prove comes from the OS (see
/// [`SEED_CONSTRUCTORS`] and [`FROM_RNG_CONSTRUCTORS`]).
fn constructor_hits(tokens: &[Token], index: usize, policy: &Policy<'_>, out: &mut Vec<Hit>) {
    let os_source = policy.os_source;
    let os_path = format!("{}::rngs::{os_source}", policy.os_crate);
    let token = &tokens[index];
    let Some(name) = token.ident() else {
        return;
    };
    let line = token.line;
    if SEED_CONSTRUCTORS.contains(&name) {
        out.push(Hit {
            line,
            what: format!(
                "`{name}` seeds a generator from a value that is not the OS CSPRNG (use `try_from_rng(&mut {os_source})`)"
            ),
        });
    } else if FROM_RNG_CONSTRUCTORS.contains(&name) {
        match call_arguments(tokens, index + 1) {
            None => out.push(Hit {
                line,
                what: format!("`{name}` is not called directly, so the guard cannot see its seed source (call it with `&mut {os_source}`)"),
            }),
            Some(arguments) if !is_os_rng_argument(arguments, policy) => {
                out.push(Hit {
                    line,
                    what: format!("`{name}` seeds from something other than exactly `&mut {os_source}` (or `&mut {os_path}`)"),
                });
            }
            Some(_) => {}
        }
    }
}

/// Whether `arguments` are exactly `&mut <os>` or
/// `&mut [::]<rand>::rngs::<os>` (`<os>` the policy's OS generator, `<rand>`
/// a name of the `rand` crate). Nothing else counts: a block or `if` that
/// merely mentions the generator does not prove where the seed comes from.
fn is_os_rng_argument(arguments: &[Token], policy: &Policy<'_>) -> bool {
    let [and, mutable, path @ ..] = arguments else {
        return false;
    };
    if !and.is_punct('&') || !mutable.is_keyword("mut") {
        return false;
    }
    let path = match path {
        [last] => return last.ident() == Some(policy.os_source),
        [first, second, rest @ ..] if first.is_punct(':') && second.is_punct(':') => rest,
        _ => path,
    };
    matches!(path, [krate, c1, c2, rngs, c3, c4, last]
        if krate.ident().is_some_and(|name| policy.rand_names.iter().any(|rand| rand == name))
            && c1.is_punct(':') && c2.is_punct(':') && c3.is_punct(':') && c4.is_punct(':')
            && rngs.ident() == Some("rngs")
            && last.ident() == Some(policy.os_source))
}

/// Reports a definition, alias or binding of the OS generator's name
/// (`os_source`: `SysRng`, or `OsRng` in `pigeon-crypto`) at `index`:
/// after `struct`, `enum`, `union`, `type`, `trait`, `fn`, `let`, `const`,
/// `static`, `mod`, `as`, `for`, `ref`, `mut` (not `&mut`), as a `name:`
/// parameter or field, as a `name =` or `name =>` binding, or alone
/// between `|` and `,` or `|` (a closure parameter). The exact-argument proof of
/// [`is_os_rng_argument`] is worthless if the name can mean something else.
fn sys_rng_binding_hits(tokens: &[Token], index: usize, policy: &Policy<'_>, out: &mut Vec<Hit>) {
    const BINDING_KEYWORDS: &[&str] = &[
        "struct", "enum", "union", "type", "trait", "fn", "let", "const", "static", "mod", "as",
        "for", "ref",
    ];
    let token = &tokens[index];
    if token.ident() != Some(policy.os_source) {
        return;
    }
    let before = index.checked_sub(1).map(|i| &tokens[i]);
    let before_that = index.checked_sub(2).map(|i| &tokens[i]);
    let after = tokens.get(index + 1);
    let after_that = tokens.get(index + 2);
    let is_binding_keyword = before.is_some_and(|prev| {
        BINDING_KEYWORDS
            .iter()
            .any(|keyword| prev.is_keyword(keyword))
    });
    let is_let_mut = before.is_some_and(|prev| prev.is_keyword("mut"))
        && !before_that.is_some_and(|prev| prev.is_punct('&'));
    let is_typed = after.is_some_and(|next| next.is_punct(':'))
        && !after_that.is_some_and(|next| next.is_punct(':'));
    let is_assigned = after.is_some_and(|next| next.is_punct('='));
    let is_delimited = before.is_some_and(|prev| prev.is_punct('|'))
        && after.is_some_and(|next| next.is_punct('|') || next.is_punct(','));
    if is_binding_keyword || is_let_mut || is_typed || is_assigned || is_delimited {
        out.push(binding_hit(token.line, policy));
    }
}

/// The finding for a definition, alias or binding of `os_source`.
fn binding_hit(line: usize, policy: &Policy<'_>) -> Hit {
    let os_source = policy.os_source;
    let os_path = format!("{}::rngs::{os_source}", policy.os_crate);
    Hit {
        line,
        what: format!(
            "`{os_source}` is defined, aliased or bound here: the guard accepts `&mut {os_source}` only as the OS generator `{os_path}`, so the name must mean nothing else"
        ),
    }
}

/// Indices of the tokens that name an enum variant `os_source`, in any
/// `enum` body (`enum E { OsRng, Other(u8), OsRng { x: u8 } }`): a variant
/// is the first identifier of the body and of each top-level
/// comma-separated part, after its attributes. A variant named like the OS
/// generator would let `&mut E::OsRng`-style code and a later bare `OsRng`
/// (after `use E::*`) pass for the real one.
fn os_source_variants(tokens: &[Token], os_source: &str) -> Vec<usize> {
    let mut found = Vec::new();
    for (enum_index, token) in tokens.iter().enumerate() {
        if !token.is_keyword("enum") {
            continue;
        }
        let Some(open) = tokens[enum_index..]
            .iter()
            .position(|next| next.is_punct('{') || next.is_punct(';'))
            .map(|offset| enum_index + offset)
            .filter(|open| tokens[*open].is_punct('{'))
        else {
            continue;
        };
        collect_variants(tokens, open, os_source, &mut found);
    }
    found
}

/// Adds to `found` the variants named `os_source` of the enum body whose
/// `{` is at `open`.
fn collect_variants(tokens: &[Token], open: usize, os_source: &str, found: &mut Vec<usize>) {
    let mut depth = 0usize;
    let mut expecting_variant = true;
    let mut index = open + 1;
    while index < tokens.len() {
        let token = &tokens[index];
        if depth == 0 && expecting_variant && token.is_punct('#') {
            // An attribute of the variant: skip `#[…]`.
            index = tokens[index..]
                .iter()
                .position(|next| next.is_punct('['))
                .map_or(tokens.len(), |offset| group_end(tokens, index + offset));
            continue;
        }
        if depth == 0 && expecting_variant {
            if token.ident() == Some(os_source) {
                found.push(index);
            }
            expecting_variant = false;
        }
        match token.kind {
            TokenKind::Punct('(' | '[' | '{') => depth += 1,
            TokenKind::Punct(')' | ']') => depth = depth.saturating_sub(1),
            TokenKind::Punct('}') => {
                if depth == 0 {
                    return;
                }
                depth -= 1;
            }
            TokenKind::Punct(',') if depth == 0 => expecting_variant = true,
            _ => {}
        }
        index += 1;
    }
}

/// The index just after the bracket group whose opening bracket is at `open`.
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

/// The tokens between the parentheses of the call whose `(` is at `open`,
/// or `None` when no `(` is there (a function reference, not a call).
fn call_arguments(tokens: &[Token], open: usize) -> Option<&[Token]> {
    if !tokens.get(open)?.is_punct('(') {
        return None;
    }
    let mut depth = 0usize;
    for (offset, token) in tokens[open..].iter().enumerate() {
        if token.is_punct('(') {
            depth += 1;
        } else if token.is_punct(')') {
            depth -= 1;
            if depth == 0 {
                return Some(&tokens[open + 1..open + offset]);
            }
        }
    }
    Some(&tokens[open + 1..])
}

/// Whether `::` starts at `index`.
fn is_path_separator(tokens: &[Token], index: usize) -> bool {
    tokens.get(index).is_some_and(|token| token.is_punct(':'))
        && tokens
            .get(index + 1)
            .is_some_and(|token| token.is_punct(':'))
}

/// A path that starts at the `rand` name at `start`: reported when one of
/// its segments is a `ThreadRng` function.
fn path_hit(tokens: &[Token], start: usize, out: &mut Vec<Hit>) {
    let mut segments = vec![tokens[start].ident().unwrap_or_default().to_owned()];
    let mut index = start + 1;
    while is_path_separator(tokens, index) {
        // `rand::$f(…)` in a `macro_rules!` body: the function is chosen by
        // the invocation, which the guard does not expand. Fail closed.
        if tokens
            .get(index + 2)
            .is_some_and(|token| token.is_punct('$'))
        {
            out.push(Hit {
                line: tokens[start].line,
                what: format!(
                    "`{}::$…`: a macro fragment names the function, so the guard cannot see whether it draws from `ThreadRng`",
                    segments.join("::")
                ),
            });
            return;
        }
        let Some(name) = tokens.get(index + 2).and_then(Token::ident) else {
            break;
        };
        segments.push(name.to_owned());
        index += 3;
    }
    // A `THREAD_RNG_NAMES` segment is already reported by `name_hits`.
    let reaches_thread_rng = segments.iter().skip(1).any(|segment| {
        THREAD_RNG_FUNCTIONS.contains(&segment.as_str())
            && !THREAD_RNG_NAMES.contains(&segment.as_str())
    });
    if reaches_thread_rng {
        out.push(Hit {
            line: tokens[start].line,
            what: format!("`{}` draws from `ThreadRng`", segments.join("::")),
        });
    }
}

/// A `use` statement (from `use` to its `;`) that names the `rand` crate.
fn use_hits(statement: &[Token], is_rand: &dyn Fn(&Token) -> bool, out: &mut Vec<Hit>) {
    let first_rand = statement.iter().position(is_rand).unwrap_or_default();
    name_hits(statement, out);
    for (offset, token) in statement.iter().enumerate().skip(first_rand) {
        let line = token.line;
        if let Some(name) = token.ident()
            && offset > first_rand
            && THREAD_RNG_FUNCTIONS.contains(&name)
            && !THREAD_RNG_NAMES.contains(&name)
        {
            out.push(Hit {
                line,
                what: format!("`use` of rand's `{name}`, which draws from `ThreadRng`"),
            });
        }
        if token.is_punct('*') {
            out.push(Hit {
                line,
                what: "glob `use` from rand: `*` can import `rng`, `random` or `ThreadRng` under bare names the guard does not follow".into(),
            });
        }
        if token.is_keyword("as")
            && let Some(alias) = statement.get(offset + 1).and_then(Token::ident)
            && alias != "_"
        {
            out.push(Hit {
                line,
                what: format!("alias `as {alias}` in a `use` from rand: the guard does not follow aliases (write the path out, or `as _`)"),
            });
        }
    }
}

/// The index just after the `;` that ends the statement at `start` (or the
/// end of the tokens).
fn statement_end(tokens: &[Token], start: usize) -> usize {
    tokens[start..]
        .iter()
        .position(|token| token.is_punct(';'))
        .map_or(tokens.len(), |offset| start + offset + 1)
}

/// A `pigeon-guards:` line comment.
enum Directive {
    /// A well-formed allow comment, and whether a hit used it.
    Allow { used: bool },
    /// A comment that starts with `pigeon-guards:` but is not a valid
    /// allow comment: why.
    Malformed(String),
}

/// Every `pigeon-guards:` line comment of `src`, by 1-based line. Only a
/// line that holds nothing but a `//` comment counts; doc comments
/// (`///`, `//!`) and text inside literals never do.
/// When `allowed` is false (`pigeon-crypto`), every directive is malformed:
/// the comment is refused and excuses nothing.
fn directives(src: &str, allowed: bool) -> BTreeMap<usize, Directive> {
    let code = strip_comments(src);
    let prefix = NON_SECURITY_RANDOM_ALLOW
        .split_once(' ')
        .map_or(NON_SECURITY_RANDOM_ALLOW, |(head, _)| head);
    let mut out = BTreeMap::new();
    for (index, (line, code_line)) in src.lines().zip(code.lines()).enumerate() {
        let text = line.trim();
        let Some(body) = text.strip_prefix("//") else {
            continue;
        };
        if !code_line.trim().is_empty() || body.starts_with('/') || body.starts_with('!') {
            continue;
        }
        let body = body.trim();
        if !body.starts_with(prefix) {
            continue;
        }
        let directive = if allowed {
            parse_directive(body)
        } else {
            Directive::Malformed(
                "allow(non-security-random) comment in pigeon-crypto: every random value there has a security role, so the comment is not accepted (remove it)".into(),
            )
        };
        out.insert(index + 1, directive);
    }
    out
}

/// The directive in `body`, the text of a line comment that starts with
/// the `pigeon-guards:` prefix.
fn parse_directive(body: &str) -> Directive {
    match body.strip_prefix(NON_SECURITY_RANDOM_ALLOW) {
        Some(reason) if reason.chars().any(char::is_alphabetic) => Directive::Allow { used: false },
        Some(_) => Directive::Malformed(
            "allow(non-security-random) comment without a reason (say why the value has no security role)".into(),
        ),
        None => Directive::Malformed(format!(
            "malformed guard comment `{body}`: the only form is `// {NON_SECURITY_RANDOM_ALLOW} <reason>`"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{Policy, findings};

    fn rand_names() -> Vec<String> {
        vec!["rand".into()]
    }

    /// `(line, detail)` of every finding of a crate on `rand` 0.10.
    fn found(src: &str) -> Vec<(usize, String)> {
        found_under(src, &Policy::product(&rand_names()))
    }

    fn found_under(src: &str, policy: &Policy<'_>) -> Vec<(usize, String)> {
        findings(src, policy)
            .into_iter()
            .map(|finding| (finding.line, finding.detail))
            .collect()
    }

    /// `(line, detail)` of every finding of `pigeon-crypto`, which names
    /// `rand` 0.9 as `rand09`.
    fn found_in_crypto(src: &str) -> Vec<(usize, String)> {
        let names = vec!["rand".to_owned(), "rand09".to_owned()];
        found_under(src, &Policy::crypto(&names))
    }

    fn crypto_lines(src: &str) -> Vec<usize> {
        found_in_crypto(src)
            .into_iter()
            .map(|(line, _)| line)
            .collect()
    }

    fn lines(src: &str) -> Vec<usize> {
        found(src).into_iter().map(|(line, _)| line).collect()
    }

    #[test]
    fn rand_rng_random_and_thread_rng_are_reported() {
        let src = "\
fn a() -> u64 { rand::random() }
fn b() { let mut rng = rand::rng(); }
fn c() { let x: u8 = ::rand::random_range(0..3); }
fn d(r: rand::rngs::ThreadRng) {}
fn e() { let r = rand::thread_rng(); }
fn f() { let v = rand::random::<u32>(); }
fn g() { libp2p::rand::fill(&mut buf); }
fn h() { let s = StdRng::from_rng(&mut rand
    ::rng()); }
";
        // Line 8 holds two findings: `rand::rng` and `from_rng` seeded from it.
        assert_eq!(lines(src), vec![1, 2, 3, 4, 5, 6, 7, 8, 8]);
    }

    #[test]
    fn imports_of_thread_rng_functions_globs_and_aliases_are_reported() {
        let src = "\
use rand::rngs::ThreadRng;
use rand::{random, rngs::SysRng};
use rand::prelude::*;
use rand as r;
use rand::{self as r2};
pub use rand::rng as make;
extern crate rand as r3;
use rand::{TryRng as _, rngs::SysRng};
use rand;
";
        assert_eq!(lines(src), vec![1, 2, 3, 4, 5, 6, 6, 7]);
    }

    #[test]
    fn a_manifest_alias_of_rand_is_followed() {
        let names = vec!["rand".to_owned(), "r10".to_owned()];
        let src = "fn a() -> u8 { r10::random() }\nuse r10::*;\n";
        let found: Vec<usize> = findings(src, &Policy::product(&names))
            .iter()
            .map(|f| f.line)
            .collect();
        assert_eq!(found, vec![1, 2]);
    }

    #[test]
    fn sys_rng_methods_comments_and_strings_are_not_reported() {
        let src = r#"
use rand::{TryRng as _, rngs::SysRng};
// rand::random() is never used here; ThreadRng neither.
/// Not `rand::rng()`.
fn a(bytes: &mut [u8]) { SysRng.try_fill_bytes(bytes).ok(); }
fn b(rng: &mut impl Rng) -> u8 { rng.random() }
fn c() { let s = "rand::random() ThreadRng"; }
fn d(x: &mut Thing) { x.fill(); random(); rng(); }
"#;
        assert!(found(src).is_empty(), "{:?}", found(src));
    }

    #[test]
    fn cfg_test_items_and_test_only_files_are_skipped() {
        let src = "\
fn real() {}
#[cfg(test)]
mod tests {
    use rand::rngs::ThreadRng;
    fn t() -> u8 { rand::random() }
}
fn after() -> u8 { rand::random() }
";
        assert_eq!(lines(src), vec![7]);
        let test_only_file = found("#![cfg(test)]\nfn t() -> u8 { rand::random() }\n");
        assert!(test_only_file.is_empty(), "{test_only_file:?}");
    }

    #[test]
    fn an_allow_comment_with_a_reason_on_the_line_before_allows_the_use() {
        let src = "\
// pigeon-guards: allow(non-security-random): jitter for retry backoff
fn a() -> u64 { rand::random() }
fn b() -> u64 { rand::random() }
";
        assert_eq!(lines(src), vec![3]);
    }

    #[test]
    fn an_allow_comment_without_a_reason_is_reported_and_allows_nothing() {
        for comment in [
            "// pigeon-guards: allow(non-security-random):",
            "// pigeon-guards: allow(non-security-random):   ",
            "// pigeon-guards: allow(non-security-random): --",
        ] {
            let src = format!("{comment}\nfn a() -> u64 {{ rand::random() }}\n");
            let found = found(&src);
            assert_eq!(found.len(), 2, "{comment}: {found:?}");
            assert!(found[0].1.contains("without a reason"), "{found:?}");
            assert!(found[1].1.contains("draws from `ThreadRng`"), "{found:?}");
        }
    }

    #[test]
    fn malformed_misplaced_and_unused_allow_comments_are_reported() {
        let src = "\
// pigeon-guards: allow(non-security-rand): typo
fn a() -> u64 { rand::random() }
// pigeon-guards: allow(non-security-random): two lines above

fn b() -> u64 { rand::random() }
fn c() -> u64 { rand::random() } // pigeon-guards: allow(non-security-random): trailing
/// pigeon-guards: allow(non-security-random): a doc comment is not a directive
fn d() -> u64 { rand::random() }
const S: &str = \"// pigeon-guards: allow(non-security-random): in a string\";
fn e() -> u64 { rand::random() }
";
        let found = found(src);
        let lines: Vec<usize> = found.iter().map(|(line, _)| *line).collect();
        assert_eq!(lines, vec![1, 2, 3, 5, 6, 8, 10], "{found:?}");
        assert!(found[0].1.contains("malformed guard comment"), "{found:?}");
        assert!(
            found[2]
                .1
                .contains("no flagged random-number use on the next line"),
            "{found:?}"
        );
    }

    #[test]
    fn non_os_generators_are_reported_wherever_they_are_named() {
        let src = "\
use rand::rngs::SmallRng;
use rand_xoshiro::Xoshiro256PlusPlus;
use rand_xoshiro::{Xoroshiro128Plus as X};
fn a(r: &mut SmallRng) {}
fn b() -> Xoshiro128StarStar { todo!() }
";
        assert_eq!(lines(src), vec![1, 2, 3, 4, 5], "{:?}", found(src));
        assert!(found(src)[0].1.contains("not the OS CSPRNG"));
    }

    #[test]
    fn seeded_constructors_are_reported_through_any_type_name_or_alias() {
        let src = "\
fn a() -> StdRng { StdRng::seed_from_u64(7) }
fn b(s: [u8; 32]) -> ChaCha20Rng { ChaCha20Rng::from_seed(s) }
fn c() -> R { <R as SeedableRng>::seed_from_u64(1) }
fn d<T: SeedableRng>() -> T { T::from_seed(Default::default()) }
fn e() -> StdRng { StdRng::from_rng(&mut thread) }
fn f() -> StdRng { ChaCha8Rng::try_from_rng(&mut my_rng()).unwrap() }
fn g(v: Vec<Seed>) { v.into_iter().map(StdRng::from_rng); }
";
        assert_eq!(lines(src), vec![1, 2, 3, 4, 5, 6, 7], "{:?}", found(src));
    }

    #[test]
    fn os_seeded_generators_and_plain_mentions_are_not_reported() {
        let src = "\
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};
use rand_chacha::ChaCha20Rng;
fn a(rng: &mut StdRng, other: &mut ChaCha20Rng) {}
fn b() -> StdRng { StdRng::try_from_rng(&mut SysRng).unwrap() }
fn c() -> ChaCha20Rng { ChaCha20Rng::try_from_rng(&mut SysRng).unwrap() }
fn d() -> StdRng { StdRng::try_from_rng(&mut ::rand::rngs::SysRng).unwrap() }
fn e2() -> StdRng { StdRng::try_from_rng(&mut rand::rngs::SysRng).unwrap() }
fn g(bytes: &mut [u8]) { SysRng
    .try_fill_bytes(bytes).ok(); Foo::from_seed_bytes(bytes); }
use rand::{TryRng as _, rngs::SysRng};
fn h(x: Wrapper<SysRng>) -> &mut SysRng { todo!() }
fn e() { let derive_from_seed = 1; let seed_from = 2; let small_rng = 3; }
";
        assert!(found(src).is_empty(), "{:?}", found(src));
    }

    #[test]
    fn the_allow_comment_allows_a_non_os_generator() {
        let src = "\
// pigeon-guards: allow(non-security-random): shuffles a UI list
fn a() -> SmallRng { SmallRng::seed_from_u64(1) }
fn b() -> SmallRng { todo!() }
";
        assert_eq!(lines(src), vec![3]);
    }

    #[test]
    fn a_macro_fragment_after_rand_is_reported() {
        let src = "\
macro_rules! draw { ($f:ident) => { rand::$f() }; }
macro_rules! other { ($f:ident) => { ::rand::$f(1) }; }
macro_rules! fine { ($f:ident) => { rand::rngs::SysRng.$f() }; }
";
        assert_eq!(lines(src), vec![1, 2], "{:?}", found(src));
        assert!(found(src)[0].1.contains("macro fragment"));
    }

    #[test]
    fn pcg_lcg_mcg_and_xorshift_generators_are_reported() {
        // One finding per distinct name per line.
        let src = "\
fn a() -> Pcg64 { Pcg64::new(1, 2) }
fn b() -> Pcg64Mcg { Pcg64Mcg::new(1) }
fn c() { Lcg64Xsh32::from_state(1, 2); Mcg128Xsl64::new(1); }
fn d() { Pcg32::try_from_rng(&mut SysRng).ok(); }
fn e() { XorShiftRng::try_from_rng(&mut SysRng).ok(); }
";
        assert_eq!(lines(src), vec![1, 2, 3, 3, 4, 5], "{:?}", found(src));
    }

    #[test]
    fn deserialize_state_is_reported() {
        assert_eq!(lines("fn a() { StdRng::deserialize_state(b); }"), vec![1]);
    }

    #[test]
    fn only_the_exact_sys_rng_argument_passes_from_rng() {
        for argument in [
            "&mut { let _ = SysRng; thread() }",
            "if flag { &mut SysRng } else { &mut other }",
            "&mut OsRng",
            "&mut SysRng, extra",
            "&SysRng",
            "SysRng",
            "&mut other::rngs::SysRng",
            "&mut rand::SysRng",
            "",
        ] {
            let src = format!("fn a() {{ StdRng::try_from_rng({argument}); }}");
            assert_eq!(lines(&src).len(), 1, "{argument}: {:?}", found(&src));
        }
    }

    #[test]
    fn definitions_aliases_and_bindings_of_sys_rng_are_reported() {
        for src in [
            "struct SysRng;",
            "enum SysRng {}",
            "type SysRng = Foo;",
            "use other::Generator as SysRng;",
            "use rand::rngs::SysRng as SysRng;",
            "fn a(SysRng: &mut Foo) {}",
            "fn a() { let SysRng = 1; }",
            "fn a() { let mut SysRng = 1; }",
            "fn a() { let f = |SysRng| 1; }",
            "fn a() { match x { SysRng => 1 } }",
            "const SysRng: u8 = 1;",
        ] {
            assert!(!lines(src).is_empty(), "{src}");
        }
    }

    #[test]
    fn crypto_reports_every_thread_rng_form_through_its_rand09_name() {
        let src = "\
fn a() -> u64 { rand09::random() }
fn b() { let mut rng = rand09::rng(); }
fn c() { let x: u8 = ::rand09::random_range(0..3); }
fn d(r: rand09::rngs::ThreadRng) {}
fn e() { let r = rand09::thread_rng(); }
fn f() { let v = rand09::random::<u32>(); }
use rand09::{random, rngs::OsRng};
use rand09::prelude::*;
use rand09 as r;
";
        assert_eq!(
            crypto_lines(src),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
            "{:?}",
            found_in_crypto(src)
        );
    }

    #[test]
    fn crypto_reports_non_os_and_seeded_generators() {
        let src = "\
fn a() -> StdRng { StdRng::seed_from_u64(7) }
fn b(s: [u8; 32]) -> ChaCha20Rng { ChaCha20Rng::from_seed(s) }
fn c() -> SmallRng { todo!() }
fn d() -> StdRng { StdRng::from_rng(&mut thread) }
fn e() -> StdRng { StdRng::try_from_rng(&mut SysRng).unwrap() }
fn f() -> Pcg64 { todo!() }
";
        assert_eq!(
            crypto_lines(src),
            vec![1, 2, 3, 4, 5, 6],
            "{:?}",
            found_in_crypto(src)
        );
    }

    #[test]
    fn crypto_accepts_the_rand_09_os_generator_and_nothing_else() {
        let src = "\
use rand09::rngs::OsRng;
use rand09::{CryptoRng, Rng, TryRngCore as _};
fn a() { let mut rng = OsRng.unwrap_err(); }
fn b() -> StdRng { StdRng::try_from_rng(&mut OsRng).unwrap() }
fn c() -> StdRng { StdRng::try_from_rng(&mut ::rand09::rngs::OsRng).unwrap() }
fn d() -> StdRng { StdRng::try_from_rng(&mut rand09::rngs::OsRng).unwrap() }
fn e() -> StdRng { StdRng::from_os_rng() }
fn f(rng: &mut impl CryptoRng) -> u8 { rng.random() }
";
        assert!(
            found_in_crypto(src).is_empty(),
            "{:?}",
            found_in_crypto(src)
        );
        // `SysRng` is the `rand` 0.10 generator: in crypto it proves nothing.
        let wrong = "fn a() { StdRng::try_from_rng(&mut SysRng); }";
        assert_eq!(crypto_lines(wrong), vec![1]);
        // And `OsRng` proves nothing outside crypto.
        assert_eq!(
            lines("fn a() { StdRng::try_from_rng(&mut OsRng); }"),
            vec![1]
        );
    }

    #[test]
    fn crypto_may_not_define_alias_or_bind_os_rng() {
        for src in [
            "struct OsRng;",
            "use other::Generator as OsRng;",
            "use rand09::rngs::OsRng as OsRng;",
            "fn a(OsRng: &mut Foo) {}",
            "fn a() { let OsRng = 1; }",
            "fn a() { let f = |OsRng| 1; }",
        ] {
            assert!(!crypto_lines(src).is_empty(), "{src}");
        }
    }

    #[test]
    fn crypto_accepts_no_allow_comment() {
        let src = "\
// pigeon-guards: allow(non-security-random): jitter
fn a() -> u64 { rand09::random() }
// pigeon-guards: allow(non-security-random): nothing flagged below
fn b() {}
";
        let found = found_in_crypto(src);
        let lines: Vec<usize> = found.iter().map(|(line, _)| *line).collect();
        assert_eq!(lines, vec![1, 2, 3], "{found:?}");
        assert!(
            found[0]
                .1
                .contains("every random value there has a security role")
        );
        assert!(found[1].1.contains("draws from `ThreadRng`"));
        assert!(found[1].1.contains("accepts no allow comment"));
    }

    #[test]
    fn crypto_cfg_test_items_and_comments_are_skipped() {
        let src = "\
// rand09::random() in a comment
fn real() { let s = \"rand09::random() ThreadRng\"; }
#[cfg(test)]
mod tests {
    fn t() -> u8 { rand09::random() }
}
";
        assert!(
            found_in_crypto(src).is_empty(),
            "{:?}",
            found_in_crypto(src)
        );
    }

    #[test]
    fn raw_identifiers_and_turbofish_do_not_hide_a_thread_rng_use() {
        let src = "\
fn a() -> u64 { rand::r#random() }
fn b() { let mut rng = rand::r#rng(); }
fn c(r: rand::rngs::r#ThreadRng) {}
fn d() { let r = r#thread_rng(); }
fn e() -> u32 { rand::random::<u32>() }
fn f() -> u32 { rand::random :: < u32 > () }
fn g() { StdRng::r#seed_from_u64(1); }
fn h() { <StdRng>::from_seed::<>(s); }
fn i() -> r#SmallRng { todo!() }
";
        assert_eq!(
            lines(src),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
            "{:?}",
            found(src)
        );
        assert_eq!(
            crypto_lines(&src.replace("rand::", "rand09::")),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9]
        );
    }

    #[test]
    fn step_rng_is_a_non_os_generator() {
        let src = "\
use rand09::rngs::mock::StepRng;
fn a() -> StepRng { StepRng::new(1, 1) }
";
        assert_eq!(crypto_lines(src), vec![1, 2], "{:?}", found_in_crypto(src));
        assert!(found_in_crypto(src)[0].1.contains("not the OS CSPRNG"));
        assert_eq!(lines(src), vec![1, 2]);
    }

    #[test]
    fn an_os_generator_name_defined_as_an_enum_variant_is_reported() {
        let variants = [
            "enum E { OsRng }",
            "enum E { A, OsRng }",
            "enum E { A, OsRng(u8), B }",
            "enum E { A, OsRng { x: u8 } }",
            "enum E { #[doc = \"x\"] OsRng = 1 }",
            "enum E<T, const N: usize> where T: Copy { A(T), #[a] #[b(c, d)] OsRng }",
            "pub(crate) enum E { A { x: (u8, u8) }, OsRng, }",
        ];
        for src in variants {
            assert_eq!(crypto_lines(src), vec![1], "{src}");
            // The same shapes with the 0.10 name, in a product crate.
            let product = src.replace("OsRng", "SysRng");
            assert_eq!(lines(&product), vec![1], "{product}");
        }
        // The name inside a variant's payload, or in another enum's
        // unrelated position, is not a variant definition.
        for src in [
            "enum E { A(OsRng), B { x: OsRng } }",
            "enum E { A = OsRng::VALUE }",
            "fn f() { let x = E::OsRng; }",
        ] {
            assert!(
                crypto_lines(src).is_empty(),
                "{src}: {:?}",
                found_in_crypto(src)
            );
        }
    }

    #[test]
    fn an_enum_variant_in_test_code_is_not_reported() {
        let src = "#[cfg(test)]\nmod tests { enum E { OsRng } }\n";
        assert!(
            found_in_crypto(src).is_empty(),
            "{:?}",
            found_in_crypto(src)
        );
    }

    #[test]
    fn crypto_messages_name_the_rand_09_generator() {
        let src = "fn a() { StdRng::seed_from_u64(1); StdRng::from_rng(&mut x); struct OsRng; rand09::random(); StdRng::from_rng; }";
        let text: String = found_in_crypto(src)
            .into_iter()
            .map(|(_, detail)| detail)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("try_from_rng(&mut OsRng)"), "{text}");
        assert!(text.contains("`rand09::rngs::OsRng`"), "{text}");
        assert!(!text.contains("rand::rngs::OsRng"), "{text}");
        assert!(!text.contains("SysRng"), "{text}");
        let product: String =
            found("fn a() { StdRng::from_rng(&mut x); struct SysRng; rand::random(); }")
                .into_iter()
                .map(|(_, detail)| detail)
                .collect::<Vec<_>>()
                .join("\n");
        assert!(product.contains("`rand::rngs::SysRng`"), "{product}");
        assert!(!product.contains("rand09"), "{product}");
    }

    #[test]
    fn a_cfg_test_hidden_in_a_macro_tree_does_not_skip_the_file() {
        for src in [
            "hide!(#![cfg(test)]);\nfn a() -> u8 { rand::random() }",
            "hide![#![cfg(test)]];\nfn a() -> u8 { rand::random() }",
            "macro_rules! m ( () => ( #![cfg(test)] ) );\nfn a() -> u8 { rand::random() }",
        ] {
            assert_eq!(lines(src), vec![2], "{src}");
            let crypto = src.replace("rand::", "rand09::");
            assert_eq!(crypto_lines(&crypto), vec![2], "{crypto}");
        }
        let leading = "#![allow(dead_code)]\n#![cfg(test)]\nfn a() -> u8 { rand::random() }";
        assert!(found(leading).is_empty(), "{:?}", found(leading));
    }
}
