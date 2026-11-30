// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::DrawSite`] (PS-242, ADR 0013 section 3.3 and section 3.8 rules 1
//! and 4): the operating system's generator is named only in the approved
//! draw sites ([`rules::DRAW_SITES`]), and `getrandom` is named nowhere.
//!
//! Reported, on the code left after comments (string literals are tokens,
//! so their text never matches), in every non-test file of every member:
//! - an identifier of [`rules::OS_GENERATOR_NAMES`] (`OsRng`, `SysRng`),
//!   whatever path, import or alias it comes through (a `use` line, a type, a path segment
//!   or a value such as `let _ = dependency::OsRng;`, which no clippy row sees), unless the
//!   file is an approved site that lists that name and the identifier stands inside the body
//!   of a draw function of that site ([`rules::DRAW_SITES`], `functions`) that lists it: the
//!   free functions and the functions of the top-level `impl` blocks of the file, found by
//!   owner path (`random::fill`, `random::{impl#0}::try_fill`, the impl blocks counted in
//!   file order), a closure of the body belongs to it and a nested `fn` item does not;
//! - an identifier of [`rules::OS_SEEDING_FUNCTIONS`] (`from_os_rng`,
//!   `try_from_os_rng`, `from_entropy`): a constructor that seeds from the OS
//!   without naming a generator, in any file, approved or not;
//! - an identifier that names the `getrandom` crate: `getrandom` itself
//!   (the crate, its functions, `rustix::rand::getrandom`) and every manifest
//!   rename of the package (`getrandom02`, `getrandom03`, `getrandom04`, …),
//!   in any file, approved or not.
//!
//! A raw identifier (`r#OsRng`) is the same identifier. Items under
//! `#[cfg(test)]` are skipped ([`crate::testcode`]); whole test-only files
//! are skipped by the caller.
//!
//! # Known limitations
//!
//! The scan is lexical, like [`crate::randscan`]. It cannot see a name built
//! by a macro (`paste!`, `concat_idents!`, a `macro_rules!` that pastes a
//! fragment), or a generator that a dependency's own function returns with
//! no spelled type. A type alias is no gap outside the draw functions (the
//! name `OsRng` in it is refused there); inside a draw function of an approved
//! site (`type Os = OsRng;`) it is unseen, and that body is reviewed instead.
//! Test code is not scanned (`cfg(test)` modules and `tests/`). A file that is
//! not scanned at all is reported by the source-scope rule. These are pinned
//! by fixtures in `fixtures/adversarial/`.

use crate::lexer::{Token, TokenKind, tokens};
use crate::random_sites::DrawSite;
use crate::rules;
use crate::testcode::test_code;
use std::ops::Range;

/// One name found outside its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawFinding {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub detail: String,
}

/// Every misplaced name of non-test code in `src`, in line order.
/// `site` is the approved draw site that `src` is the file of ([`rules::draw_site`]), if any;
/// `getrandom_names` are the names under which the crate reaches the `getrandom` package
/// (`deps::getrandom_crate_names`).
#[must_use]
pub fn findings(
    src: &str,
    site: Option<&DrawSite>,
    getrandom_names: &[String],
) -> Vec<DrawFinding> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let places = site.map_or_else(Vec::new, |site| draw_places(&tokens, site));
    let mut out: Vec<DrawFinding> = tokens
        .iter()
        .enumerate()
        .filter(|(index, _)| !test.contains(*index))
        .filter_map(|(index, token)| finding(token, index, &places, getrandom_names))
        .collect();
    out.sort_by(|a, b| (a.line, &a.detail).cmp(&(b.line, &b.detail)));
    out.dedup();
    out
}

fn finding(
    token: &Token,
    index: usize,
    places: &[Place],
    getrandom_names: &[String],
) -> Option<DrawFinding> {
    let name = token.ident()?;
    let detail = if getrandom_names.iter().any(|known| known == name) {
        format!(
            "`{name}` reaches the operating system through the `getrandom` crate; no file may (ADR 0013 section 3.1): draw through the approved sites ({})",
            sites()
        )
    } else if rules::OS_SEEDING_FUNCTIONS.contains(&name) {
        format!(
            "`{name}` seeds a generator from the operating system without naming one; no file may: draw through the approved sites ({})",
            sites()
        )
    } else if rules::OS_GENERATOR_NAMES.contains(&name)
        && !places.iter().any(|place| place.allows(name, index))
    {
        format!(
            "`{name}` names the operating system's generator outside the draw functions of the approved sites of ADR 0013 section 3.3 ({})",
            sites()
        )
    } else {
        return None;
    };
    Some(DrawFinding {
        line: token.line,
        detail,
    })
}

/// The approved sites and their draw functions, for messages.
fn sites() -> String {
    rules::DRAW_SITES
        .iter()
        .map(|site| {
            let owners: Vec<&str> = site
                .functions
                .iter()
                .map(|function| function.owner)
                .collect();
            format!(
                "{}: {} in {}",
                site.crate_name,
                site.file,
                owners.join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Where one draw function of the file lets its generator names stand: the tokens of its body, less
/// the bodies of the `fn` items nested in it.
struct Place {
    /// The names of [`rules::OS_GENERATOR_NAMES`] the function lists (last segment of its generator paths).
    names: Vec<&'static str>,
    body: Range<usize>,
    nested: Vec<Range<usize>>,
}

impl Place {
    fn allows(&self, name: &str, index: usize) -> bool {
        self.names.contains(&name)
            && self.body.contains(&index)
            && !self.nested.iter().any(|nested| nested.contains(&index))
    }
}

/// The places of `site` in the file with `tokens`: the functions of `site.functions`, found by owner path.
/// A function the file no longer holds yields no place, so its names are refused (`tests/draw_sites.rs`
/// also fails a row whose function vanished).
fn draw_places(tokens: &[Token], site: &DrawSite) -> Vec<Place> {
    let module = module_path(site.file);
    let mut found = Vec::new();
    let mut impls = 0;
    let mut index = 0;
    while index < tokens.len() {
        if tokens[index].is_keyword("fn") {
            let Some(body) = fn_body(tokens, index) else {
                index += 1;
                continue;
            };
            let name = tokens[index + 1].ident().unwrap_or_default();
            found.push((format!("{module}::{name}"), body.clone()));
            index = body.end;
        } else if tokens[index].is_keyword("impl") {
            let Some(block) = block_after(tokens, index + 1) else {
                index += 1;
                continue;
            };
            for (name, body) in fn_items(tokens, block.start + 1..block.end - 1) {
                found.push((format!("{module}::{{impl#{impls}}}::{name}"), body));
            }
            impls += 1;
            index = block.end;
        } else if tokens[index].is_punct('{') {
            index = matching_brace(tokens, index).map_or(tokens.len(), |close| close + 1);
        } else {
            index += 1;
        }
    }
    site.functions
        .iter()
        .flat_map(|function| {
            found
                .iter()
                .filter(|(owner, _)| owner == function.owner)
                .map(|(_, body)| Place {
                    names: function
                        .generators
                        .iter()
                        .filter_map(|path| path.rsplit("::").next())
                        .collect(),
                    body: body.clone(),
                    nested: fn_items(tokens, body.start + 1..body.end - 1)
                        .into_iter()
                        .map(|(_, nested)| nested)
                        .collect(),
                })
        })
        .collect()
}

/// `src/random.rs` is the module `random`, `src/a/mod.rs` is `a`, `src/a/b.rs` is `a::b`.
fn module_path(file: &str) -> String {
    let path = file.strip_prefix("src/").unwrap_or(file);
    let path = path.strip_suffix(".rs").unwrap_or(path);
    path.strip_suffix("/mod").unwrap_or(path).replace('/', "::")
}

/// Every `fn NAME` of `range`, at any depth, with its body (braces included).
fn fn_items(tokens: &[Token], range: Range<usize>) -> Vec<(String, Range<usize>)> {
    range
        .filter(|&index| tokens[index].is_keyword("fn"))
        .filter_map(|index| {
            let body = fn_body(tokens, index)?;
            Some((tokens[index + 1].ident()?.to_owned(), body))
        })
        .collect()
}

/// The body of the `fn` at `fn_index` (`fn NAME ... { ... }`), or `None` for a declaration or a `fn`
/// that is no item (a function pointer type has no name after it).
fn fn_body(tokens: &[Token], fn_index: usize) -> Option<Range<usize>> {
    tokens.get(fn_index + 1)?.ident()?;
    block_after(tokens, fn_index + 2)
}

/// The `{ ... }` block that starts at the first `{` from `from` outside parentheses and brackets, or `None`
/// when a `;` comes first or the block never closes.
fn block_after(tokens: &[Token], from: usize) -> Option<Range<usize>> {
    let mut depth = 0_usize;
    for (offset, token) in tokens.get(from..)?.iter().enumerate() {
        match token.kind {
            TokenKind::Punct('(' | '[') => depth += 1,
            TokenKind::Punct(')' | ']') => depth = depth.saturating_sub(1),
            TokenKind::Punct(';') if depth == 0 => return None,
            TokenKind::Punct('{') if depth == 0 => {
                let open = from + offset;
                return Some(open..matching_brace(tokens, open)? + 1);
            }
            _ => {}
        }
    }
    None
}

/// The index of the `}` that closes the `{` at `open`.
fn matching_brace(tokens: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0_usize;
    for (offset, token) in tokens.get(open..)?.iter().enumerate() {
        if token.is_punct('{') {
            depth += 1;
        } else if token.is_punct('}') {
            depth -= 1;
            if depth == 0 {
                return Some(open + offset);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::findings;
    use crate::random_sites::{DrawFunction, DrawSite};

    fn names() -> Vec<String> {
        vec!["getrandom".into(), "getrandom03".into()]
    }

    /// The approved site of the tests: `random::fill` may hold both generators, the first impl block's
    /// `try_fill` only `OsRng`.
    const SITE: DrawSite = DrawSite {
        crate_name: "pigeon-crypto",
        file: "src/random.rs",
        names: &["OsRng", "SysRng"],
        functions: &[
            DrawFunction {
                owner: "random::fill",
                generators: &["rand_core::OsRng", "getrandom::SysRng"],
            },
            DrawFunction {
                owner: "random::{impl#0}::try_fill",
                generators: &["rand_core::OsRng"],
            },
        ],
    };

    /// A site that lists `SysRng` only, for the one-name cases.
    const SYS_ONLY: DrawSite = DrawSite {
        crate_name: "pigeon-crypto",
        file: "src/random.rs",
        names: &["SysRng"],
        functions: &[DrawFunction {
            owner: "random::fill",
            generators: &["getrandom::SysRng"],
        }],
    };

    fn lines_at(src: &str, site: Option<&DrawSite>) -> Vec<usize> {
        findings(src, site, &names())
            .into_iter()
            .map(|finding| finding.line)
            .collect()
    }

    fn lines(src: &str) -> Vec<usize> {
        lines_at(src, None)
    }

    #[test]
    fn os_generator_names_are_reported_outside_an_approved_site() {
        let src = "\
use rand::rngs::SysRng;
use rand09::rngs::OsRng as Os;
fn a() { SysRng.try_fill_bytes(b); }
fn b() { rand_core::OsRng.try_fill_bytes(b); }
fn c() -> r#OsRng { todo!() }
";
        assert_eq!(lines(src), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_value_through_a_re_export_path_is_reported_in_every_file() {
        // `disallowed_types` does not see the value of a unit struct, so this scan does.
        let src = "\
fn a() { let _ = argon2::password_hash::rand_core::OsRng; }
fn b() { let _ = sha2::digest::common::getrandom::SysRng; }
";
        // The `getrandom` segment and the `SysRng` name of line 2 are two findings.
        assert_eq!(lines(src), vec![1, 2, 2]);
        assert_eq!(
            lines_at(src, Some(&SITE)),
            vec![1, 2, 2],
            "no body of the site holds them"
        );
    }

    #[test]
    fn an_approved_site_may_use_only_the_names_it_lists_inside_its_draw_functions() {
        let src = "fn fill() { SysRng.fill(b); }\nfn x() { OsRng.fill(b); }\n";
        assert_eq!(lines_at(src, Some(&SYS_ONLY)), vec![2]);
        let src = "fn fill() { OsRng.fill(b); SysRng.fill(b); }\n";
        assert_eq!(
            lines_at(src, Some(&SYS_ONLY)),
            Vec::<usize>::new()
                .into_iter()
                .chain([1])
                .collect::<Vec<_>>()
        );
        assert_eq!(lines_at(src, Some(&SITE)), Vec::<usize>::new());
    }

    #[test]
    fn a_generator_name_outside_the_listed_bodies_of_the_site_file_is_reported() {
        let src = "\
use rand09::rngs::OsRng;
pub fn fill(b: &mut [u8]) {
    let mut draw = |mut source: rand09::rngs::OsRng| source.try_fill_bytes(b);
    draw(rand09::rngs::OsRng);
}
pub fn third(b: &mut [u8]) {
    let _ = argon2::password_hash::rand_core::OsRng;
}
struct S;
impl Source for S {
    fn try_fill(&mut self) { let _ = rand09::rngs::OsRng; }
    fn other(&mut self) { let _ = rand09::rngs::OsRng; }
}
impl Source for T {
    fn try_fill(&mut self) { let _ = rand09::rngs::OsRng; }
}
mod inner {
    pub fn fill() { let _ = rand09::rngs::OsRng; }
}
pub fn after(b: &mut [u8]) {
    fn fill() { let _ = rand09::rngs::OsRng; }
}
";
        // Reported: the `use` line (1), a third function (7), another function of impl#0 (12), the second
        // impl block (15), a module's `fill` (18: its owner is `random::inner::fill`), a nested fn (21).
        // Clean: `fill` with its closure (3 and 4), `try_fill` of impl#0 (11).
        assert_eq!(lines_at(src, Some(&SITE)), vec![1, 7, 12, 15, 18, 21]);
    }

    #[test]
    fn a_nested_fn_of_a_draw_function_gets_no_allowance_and_a_closure_does() {
        let src = "\
pub fn fill() {
    let c = || rand09::rngs::OsRng;
    fn nested() { let _ = rand09::rngs::OsRng; }
    let d = |x: u8| { let _ = OsRng; };
}
";
        assert_eq!(lines_at(src, Some(&SITE)), vec![3]);
    }

    #[test]
    fn a_declaration_a_function_pointer_and_an_impl_in_a_signature_are_no_bodies() {
        let src = "\
pub fn fill(callback: fn(u8) -> u8, x: impl Sized);
pub fn other() { let _ = OsRng; }
pub fn fill(callback: fn(u8) -> u8, x: impl Sized) { let _ = OsRng; }
impl Source for S { fn try_fill(&mut self) { let _ = OsRng; } }
";
        // The first `fill` is a declaration; the second is a body. `impl Sized` in the signature of an item
        // is no impl block, so the real impl block is still #0 when no earlier item holds an `impl` token.
        assert_eq!(lines_at(src, Some(&SITE)), vec![2]);
    }

    #[test]
    fn getrandom_is_reported_everywhere_even_in_an_approved_site() {
        let src = "\
fn a() { getrandom::fill(b); }
fn b() { getrandom03::fill(b); }
fn c() { ::getrandom::getrandom(b); }
use getrandom as g;
fn d() { rustix::rand::getrandom(b, flags); }
fn e() { r#getrandom(b); }
";
        assert_eq!(lines_at(src, Some(&SITE)), vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn os_seeding_constructors_are_reported_everywhere_even_in_an_approved_site() {
        let src = "\
fn a() -> StdRng { StdRng::from_os_rng() }
fn b() { let _ = SmallRng::try_from_os_rng(); }
fn c() -> ChaCha20Rng { ChaCha20Rng::from_entropy() }
fn d<R: SeedableRng>() -> R { R::r#from_os_rng() }
use rand09::SeedableRng as _;
fn e() { let _ = from_os_rng_helper(); let _ = my_from_entropy(); }
";
        assert_eq!(lines(src), vec![1, 2, 3, 4]);
        assert_eq!(lines_at(src, Some(&SITE)), vec![1, 2, 3, 4]);
        let found = findings(src, None, &names());
        assert!(
            found[0]
                .detail
                .contains("seeds a generator from the operating system"),
            "{found:?}"
        );
    }

    #[test]
    fn a_manifest_rename_of_getrandom_is_followed() {
        let renamed = vec!["getrandom".to_owned(), "rng_source".to_owned()];
        let found = findings("fn a() { rng_source::fill(b); }", None, &renamed);
        assert_eq!(found.len(), 1);
        let plain = findings("fn a() { rng_source::fill(b); }", None, &names());
        assert!(plain.is_empty(), "{plain:?}");
    }

    #[test]
    fn comments_strings_and_lookalike_names_are_not_reported() {
        let src = r#"
// OsRng and SysRng and getrandom in a comment.
/// `getrandom::fill` in a doc comment.
const A: &str = "OsRng SysRng getrandom";
fn b() { let os_rng = 1; let sys_rng_like = 2; getrandom_helper(); my_getrandom(); OsRngLike::new(); }
"#;
        assert_eq!(lines(src), Vec::<usize>::new());
    }

    #[test]
    fn test_code_is_skipped() {
        let src = "\
fn real() {}
#[cfg(test)]
mod tests {
    use rand::rngs::SysRng;
    fn t() { getrandom::fill(b); }
}
fn after() { SysRng.fill(b); }
";
        assert_eq!(lines(src), vec![7]);
        let whole_file = findings(
            "#![cfg(test)]\nfn t() { SysRng.fill(b); }\n",
            None,
            &names(),
        );
        assert!(whole_file.is_empty(), "{whole_file:?}");
    }

    #[test]
    fn the_message_names_the_approved_sites_and_their_functions() {
        let found = findings("fn a() { OsRng.fill(b); }", None, &names());
        assert!(
            found[0]
                .detail
                .contains("pigeon-crypto: src/random.rs in random::fill"),
            "{found:?}"
        );
        assert!(
            !found[0].detail.contains("pigeon-node"),
            "the node is no draw site since PS-774: {found:?}"
        );
    }
}
