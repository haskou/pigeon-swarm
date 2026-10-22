// SPDX-License-Identifier: AGPL-3.0-only
//! Finds `ThreadRng` randomness in non-test Rust code (ADR 0001 rule 9,
//! amendment A3): outside `pigeon-crypto`, a random value with a security
//! role comes from `rand::rngs::SysRng`, never from `ThreadRng`,
//! `rand::rng()` or `rand::random()`.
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
//! (`paste!`, `concat_idents!`), a `ThreadRng` reached through a
//! dependency's own wrapper function, or a use of an import alias made in
//! another file of the crate: `pub use rand as r;` is reported in the file
//! that makes it, but `crate::alias::r::random()` in a second file is not.
//! Both are pinned by fixtures (`paste-built-rand-path`,
//! `cross-file-rand-alias` in `fixtures/adversarial/`).

use crate::lexer::{Token, strip_comments, tokens};
use crate::rules::{NON_SECURITY_RANDOM_ALLOW, THREAD_RNG_FUNCTIONS, THREAD_RNG_NAMES};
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

/// A use of `ThreadRng` randomness before allow comments are applied.
struct Hit {
    line: usize,
    what: String,
}

/// Every unallowed `ThreadRng` use and every malformed or unused allow
/// comment of `src`, in line order. `rand_names` are the names under which
/// the crate reaches the `rand` crate (see `deps::rand_crate_names`).
#[must_use]
pub fn findings(src: &str, rand_names: &[String]) -> Vec<RandFinding> {
    let hits = hits(src, rand_names);
    let mut directives = directives(src);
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
                detail: format!(
                    "{} (ADR 0001 rule 9: outside pigeon-crypto, security-role randomness comes from `rand::rngs::SysRng`; if this value has no security role, put `// {NON_SECURITY_RANDOM_ALLOW} <reason>` on the line before)",
                    hit.what
                ),
            });
        }
    }
    for (line, directive) in directives {
        match directive {
            Directive::Allow { used: true } => {}
            Directive::Allow { used: false } => out.push(RandFinding {
                line,
                detail: "allow(non-security-random) comment with no `ThreadRng` use on the next line (remove it)".into(),
            }),
            Directive::Malformed(reason) => out.push(RandFinding { line, detail: reason }),
        }
    }
    out.sort_by(|a, b| (a.line, &a.detail).cmp(&(b.line, &b.detail)));
    out.dedup();
    out
}

/// The `ThreadRng` uses of non-test code, before allow comments.
fn hits(src: &str, rand_names: &[String]) -> Vec<Hit> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let is_rand = |token: &Token| {
        token
            .ident()
            .is_some_and(|name| rand_names.iter().any(|rand| rand == name))
    };
    let mut out = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        if test.contains(index) {
            index += 1;
            continue;
        }
        let token = &tokens[index];
        if token.is_keyword("use") {
            let end = statement_end(&tokens, index);
            if tokens[index..end].iter().any(is_rand) {
                use_hits(&tokens[index..end], &is_rand, &mut out);
            } else {
                name_hits(&tokens[index..end], &mut out);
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
        if is_rand(token) && is_path_separator(&tokens, index + 1) {
            path_hit(&tokens, index, &mut out);
        }
        index += 1;
    }
    out
}

/// Reports every identifier of [`THREAD_RNG_NAMES`] in `tokens`.
fn name_hits(tokens: &[Token], out: &mut Vec<Hit>) {
    for token in tokens {
        if let Some(name) = token.ident()
            && THREAD_RNG_NAMES.contains(&name)
        {
            out.push(Hit {
                line: token.line,
                what: format!("`{name}` draws from `ThreadRng`"),
            });
        }
    }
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
fn directives(src: &str) -> BTreeMap<usize, Directive> {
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
        let directive = match body.strip_prefix(NON_SECURITY_RANDOM_ALLOW) {
            Some(reason) if reason.chars().any(char::is_alphabetic) => {
                Directive::Allow { used: false }
            }
            Some(_) => Directive::Malformed(
                "allow(non-security-random) comment without a reason (say why the value has no security role)".into(),
            ),
            None => Directive::Malformed(format!(
                "malformed guard comment `{body}`: the only form is `// {NON_SECURITY_RANDOM_ALLOW} <reason>`"
            )),
        };
        out.insert(index + 1, directive);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::findings;

    fn rand_names() -> Vec<String> {
        vec!["rand".into()]
    }

    /// `(line, detail)` of every finding.
    fn found(src: &str) -> Vec<(usize, String)> {
        findings(src, &rand_names())
            .into_iter()
            .map(|finding| (finding.line, finding.detail))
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
        assert_eq!(lines(src), vec![1, 2, 3, 4, 5, 6, 7, 8]);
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
        let found: Vec<usize> = findings(src, &names).iter().map(|f| f.line).collect();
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
            found[2].1.contains("no `ThreadRng` use on the next line"),
            "{found:?}"
        );
    }
}
