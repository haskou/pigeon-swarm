// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::DrawSite`] (PS-242, ADR 0013 section 3.3 and section 3.8 rules 1
//! and 4): the operating system's generator is named only in the approved
//! draw sites ([`rules::DRAW_SITES`]), and `getrandom` is named nowhere.
//!
//! Reported, on the code left after comments (string literals are tokens,
//! so their text never matches), in every non-test file of every member:
//! - an identifier of [`rules::OS_GENERATOR_NAMES`] (`OsRng`, `SysRng`),
//!   whatever path, import or alias it comes through, unless the file is an
//!   approved site that lists that name;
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
//! fragment), a generator reached through a dependency's own wrapper, or a
//! type alias made inside an approved site (`type Os = OsRng;`), whose file
//! is reviewed instead. A file that is not scanned at all is reported by the
//! source-scope rule. These are pinned by fixtures in
//! `fixtures/adversarial/`.

use crate::lexer::{Token, tokens};
use crate::rules;
use crate::testcode::test_code;

/// One name found outside its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawFinding {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub detail: String,
}

/// Every misplaced name of non-test code in `src`, in line order.
/// `allowed` are the names of [`rules::OS_GENERATOR_NAMES`] the file may use
/// ([`rules::draw_site_names`]); `getrandom_names` are the names under which
/// the crate reaches the `getrandom` package (`deps::getrandom_crate_names`).
#[must_use]
pub fn findings(src: &str, allowed: &[&str], getrandom_names: &[String]) -> Vec<DrawFinding> {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    if test.whole_file {
        return Vec::new();
    }
    let mut out: Vec<DrawFinding> = tokens
        .iter()
        .enumerate()
        .filter(|(index, _)| !test.contains(*index))
        .filter_map(|(_, token)| finding(token, allowed, getrandom_names))
        .collect();
    out.sort_by(|a, b| (a.line, &a.detail).cmp(&(b.line, &b.detail)));
    out.dedup();
    out
}

fn finding(token: &Token, allowed: &[&str], getrandom_names: &[String]) -> Option<DrawFinding> {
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
    } else if rules::OS_GENERATOR_NAMES.contains(&name) && !allowed.contains(&name) {
        format!(
            "`{name}` names the operating system's generator outside the approved draw sites of ADR 0013 section 3.3 ({})",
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

/// The approved sites, for messages.
fn sites() -> String {
    rules::DRAW_SITES
        .iter()
        .map(|site| format!("{}: {}", site.crate_name, site.file))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::findings;

    fn names() -> Vec<String> {
        vec!["getrandom".into(), "getrandom03".into()]
    }

    fn lines(src: &str, allowed: &[&str]) -> Vec<usize> {
        findings(src, allowed, &names())
            .into_iter()
            .map(|finding| finding.line)
            .collect()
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
        assert_eq!(lines(src, &[]), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn an_approved_site_may_use_only_the_names_it_lists() {
        let src = "use rand::rngs::SysRng;\nfn a() { OsRng.fill(b); }\n";
        assert_eq!(lines(src, &["SysRng"]), vec![2]);
        assert_eq!(lines(src, &["OsRng"]), vec![1]);
        assert_eq!(lines(src, &["SysRng", "OsRng"]), Vec::<usize>::new());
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
        assert_eq!(lines(src, &["OsRng", "SysRng"]), vec![1, 2, 3, 4, 5, 6]);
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
        assert_eq!(lines(src, &[]), vec![1, 2, 3, 4]);
        assert_eq!(lines(src, &["OsRng", "SysRng"]), vec![1, 2, 3, 4]);
        let found = findings(src, &[], &names());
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
        let found = findings("fn a() { rng_source::fill(b); }", &[], &renamed);
        assert_eq!(found.len(), 1);
        let plain = findings("fn a() { rng_source::fill(b); }", &[], &names());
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
        assert_eq!(lines(src, &[]), Vec::<usize>::new());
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
        assert_eq!(lines(src, &[]), vec![7]);
        let whole_file = findings("#![cfg(test)]\nfn t() { SysRng.fill(b); }\n", &[], &names());
        assert!(whole_file.is_empty(), "{whole_file:?}");
    }

    #[test]
    fn the_message_names_the_approved_sites() {
        let found = findings("fn a() { OsRng.fill(b); }", &[], &names());
        assert!(
            found[0].detail.contains("pigeon-crypto: src/random.rs"),
            "{found:?}"
        );
        assert!(
            !found[0].detail.contains("pigeon-node"),
            "the node is no draw site since PS-774: {found:?}"
        );
    }
}
