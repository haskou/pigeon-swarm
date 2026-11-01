// SPDX-License-Identifier: AGPL-3.0-only
//! Finds suppressions of the `disallowed_methods` / `disallowed_types` lints
//! in Rust source (PS-098, ADR 0002 section 5, follow-up 1).
//!
//! The crate-local `clippy.toml` lists forbid calls and types; one
//! `#[allow(clippy::disallowed_types)]` in the wrong module undoes them. The
//! scan reads the token stream ([`crate::lexer`]: comments are gone, string
//! contents are one token), so a doc comment or a string that merely mentions
//! an `allow` is not reported. It reports every `allow(…)`, `expect(…)` and
//! `warn(…)` ([`rules::SUPPRESSING_ATTRIBUTES`]) whose arguments name:
//! - a guarded lint ([`rules::GUARDED_LINTS`]) or one of its old names
//!   ([`rules::RENAMED_GUARDED_LINTS`], which rustc still accepts), as
//!   `clippy::disallowed_types` or without the `clippy::` prefix;
//! - a group that contains one: `clippy::all`, `clippy::style` or `warnings`, and the bare `all` and
//!   `style`, which rustc reads as the clippy groups.
//!
//! Outer and inner attributes (`#[…]`, `#![…]`) and attributes inside
//! `cfg_attr(…)` all look alike at this level, so all are covered. The lint
//! may be anywhere in the argument list, in any order, with or without
//! `reason = "…"`, and spaces around `::` do not matter.
//!
//! # Mentions
//!
//! A guarded lint name that is an identifier outside the arguments of
//! `deny(…)` / `forbid(…)` is reported as a *mention* too. It catches the
//! escapes that hand the name to a macro, which then writes the attribute
//! (`macro_rules! quiet { ($lint:meta) => { #[allow($lint)] … } }` used as
//! `quiet!(clippy::disallowed_types)`), without expanding macros.
//!
//! # Known limitations
//!
//! The scan is lexical. It cannot see a suppression produced by a macro from
//! a dependency, a lint name assembled by `concat!` or `paste!`, or one
//! passed on the command line or in a manifest: [`crate::lintconfig`] reads
//! those.

use crate::lexer::{Token, tokens};
use crate::rules::{SUPPRESSING_ATTRIBUTES, WARNINGS_GROUP, guarded_lint, is_guarded_group};

/// What a suppression silences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Silenced {
    /// One guarded lint, by its current name without prefix
    /// (`disallowed_types`, also for the old name `disallowed_type`).
    Lint(&'static str),
    /// A group of lints that contains the guarded ones, as written.
    Group(String),
}

/// How the name appeared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// In the arguments of an `allow`, `expect` or `warn`.
    Attribute(&'static str),
    /// As a bare identifier outside the arguments of any attribute that
    /// denies it (see the module docs).
    Mention,
}

/// One suppression found in a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suppression {
    /// 1-based line of the attribute name, or of the mention.
    pub line: usize,
    /// How the name appeared.
    pub form: Form,
    /// What it silences.
    pub silenced: Silenced,
    /// True when the attribute is a direct argument of
    /// `cfg_attr(not(pigeon_keys_audit), ...)`: the one form the key adapter's `mod.rs` may use, so
    /// that the audit clippy pass (`--cfg pigeon_keys_audit`) sees the code without the suppression
    /// (PS-796, [`crate::rules::AUDIT_CFG`]).
    pub gated: bool,
}

/// Every suppression of a guarded lint, or of a group containing one, in
/// `src`, in source order.
#[must_use]
pub fn suppressions(src: &str) -> Vec<Suppression> {
    let tokens = tokens(src);
    let mut found = Vec::new();
    // Token ranges that are the arguments of an attribute-like call: a name
    // inside is judged by the attribute (suppressing, or denying).
    let mut covered: Vec<std::ops::Range<usize>> = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        let Some(name) = token.ident() else { continue };
        let suppressing = SUPPRESSING_ATTRIBUTES.iter().copied().find(|a| *a == name);
        let strict = matches!(name, "deny" | "forbid");
        if (suppressing.is_none() && !strict)
            || !tokens.get(index + 1).is_some_and(|next| next.is_punct('('))
        {
            continue;
        }
        let end = argument_end(&tokens, index + 1);
        covered.push(index + 2..end);
        let Some(attribute) = suppressing else {
            continue;
        };
        for path in lint_paths(&tokens[index + 2..end]) {
            if let Some(silenced) = classify(&path) {
                found.push(Suppression {
                    line: token.line,
                    form: Form::Attribute(attribute),
                    silenced,
                    gated: gated_by_audit_cfg(&tokens, index),
                });
            }
        }
    }
    for (index, token) in tokens.iter().enumerate() {
        let lint = token.ident().and_then(guarded_lint);
        if let Some(lint) = lint
            && !covered.iter().any(|range| range.contains(&index))
        {
            found.push(Suppression {
                line: token.line,
                form: Form::Mention,
                silenced: Silenced::Lint(lint),
                gated: false,
            });
        }
    }
    found.sort_by_key(|hit| hit.line);
    found
}

/// True when the attribute whose name is at `attribute` is a direct argument of
/// `cfg_attr(not(<audit cfg>), ...)`: the enclosing call is `cfg_attr`, its first argument is exactly
/// `not(pigeon_keys_audit)`, and the attribute starts right after a comma at the depth of that call.
fn gated_by_audit_cfg(tokens: &[Token], attribute: usize) -> bool {
    let mut depth = 0_usize;
    let mut open = None;
    for index in (0..attribute).rev() {
        if tokens[index].is_punct(')') {
            depth += 1;
        } else if tokens[index].is_punct('(') {
            if depth == 0 {
                open = Some(index);
                break;
            }
            depth -= 1;
        }
    }
    let Some(open) = open else { return false };
    let called_cfg_attr = open
        .checked_sub(1)
        .and_then(|before| tokens[before].ident())
        .is_some_and(|name| name == "cfg_attr");
    let after_comma = attribute
        .checked_sub(1)
        .is_some_and(|before| tokens[before].is_punct(','));
    let first_argument: Vec<&str> = tokens[open + 1..attribute]
        .iter()
        .take_while(|token| !token.is_punct(','))
        .filter_map(|token| token.ident())
        .collect();
    let first_argument_tokens = tokens[open + 1..attribute]
        .iter()
        .take_while(|token| !token.is_punct(','))
        .count();
    called_cfg_attr
        && after_comma
        && first_argument == ["not", crate::rules::AUDIT_CFG]
        && first_argument_tokens == 4
}

/// The index of the `)` that closes the `(` at `open`, or the end of the
/// tokens when the source ends first (an unterminated attribute still gets
/// its arguments read).
fn argument_end(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0_usize;
    for (index, token) in tokens.iter().enumerate().skip(open) {
        if token.is_punct('(') {
            depth += 1;
        } else if token.is_punct(')') {
            depth -= 1;
            if depth == 0 {
                return index;
            }
        }
    }
    tokens.len()
}

/// The `a::b::c` paths in `arguments`, each as its segments. `reason = "…"`
/// and other `name = value` pairs yield a one-segment path that matches
/// nothing.
fn lint_paths(arguments: &[Token]) -> Vec<Vec<&str>> {
    let mut paths = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        if let Some(name) = arguments[index].ident() {
            current.push(name);
            let continues = arguments.get(index + 1).is_some_and(|k| k.is_punct(':'))
                && arguments.get(index + 2).is_some_and(|k| k.is_punct(':'));
            if continues {
                index += 3;
                continue;
            }
            paths.push(std::mem::take(&mut current));
        } else if !current.is_empty() {
            paths.push(std::mem::take(&mut current));
        }
        index += 1;
    }
    if !current.is_empty() {
        paths.push(current);
    }
    paths
}

/// What the lint path `segments` silences, if it matters to the guard.
fn classify(segments: &[&str]) -> Option<Silenced> {
    let (last, prefix) = match segments {
        [] => return None,
        [only] => (*only, None),
        [.., prefix, last] => (*last, Some(*prefix)),
    };
    let clippy_prefixed = prefix == Some("clippy");
    if let Some(lint) = guarded_lint(last)
        && (clippy_prefixed || prefix.is_none())
    {
        return Some(Silenced::Lint(lint));
    }
    let group = if clippy_prefixed {
        is_guarded_group(last)
    } else {
        // A bare `all` or `style` is read by rustc as `clippy::all` / `clippy::style` (SL-PS833 F1).
        prefix.is_none() && (last == WARNINGS_GROUP || is_guarded_group(last))
    };
    group.then(|| Silenced::Group(segments.join("::")))
}

#[cfg(test)]
mod tests {
    use super::{Form, Silenced, suppressions};

    /// `attribute(name)` of every suppression in `src`; `mention(name)` for
    /// a name outside an attribute.
    fn found(src: &str) -> Vec<String> {
        suppressions(src)
            .iter()
            .map(|hit| {
                let what = match &hit.silenced {
                    Silenced::Lint(lint) => (*lint).to_owned(),
                    Silenced::Group(group) => group.clone(),
                };
                match hit.form {
                    Form::Attribute(attribute) => format!("{attribute}({what})"),
                    Form::Mention => format!("mention({what})"),
                }
            })
            .collect()
    }

    #[test]
    fn every_attribute_form_of_every_guarded_lint_is_found() {
        for attribute in ["allow", "expect", "warn"] {
            for lint in ["disallowed_types", "disallowed_methods"] {
                for wrapper in [
                    format!("#[{attribute}(clippy::{lint})] fn f() {{}}"),
                    format!("#![{attribute}(clippy::{lint})]"),
                    format!("#[cfg_attr(test, {attribute}(clippy::{lint}))] fn f() {{}}"),
                    format!(
                        "#[cfg_attr(feature = \"a\", derive(Debug), {attribute}(clippy::{lint}, reason = \"x\"))] fn f() {{}}"
                    ),
                    format!("#[{attribute}(unused, clippy::pedantic, clippy::{lint})] fn f() {{}}"),
                    format!("#[{attribute}(clippy :: {lint})] fn f() {{}}"),
                    format!("#[{attribute}(::clippy::{lint})] fn f() {{}}"),
                    format!("#[{attribute}(\n    clippy::{lint},\n)] fn f() {{}}"),
                    format!("#[r#{attribute}(clippy::{lint})] fn f() {{}}"),
                    format!("#[{attribute}({lint})] fn f() {{}}"),
                    format!(
                        "macro_rules! m {{ () => {{ #[{attribute}(clippy::{lint})] fn g() {{}} }}; }}"
                    ),
                ] {
                    assert_eq!(
                        found(&wrapper),
                        vec![format!("{attribute}({lint})")],
                        "{wrapper}"
                    );
                }
            }
        }
    }

    #[test]
    fn old_names_of_the_lints_stand_for_the_lint() {
        assert_eq!(
            found(
                "#![allow(renamed_and_removed_lints)]\n#[allow(clippy::disallowed_type)]\nfn f() {}\n#[expect(clippy::disallowed_method, reason = \"x\")]\nfn g() {}"
            ),
            vec!["allow(disallowed_types)", "expect(disallowed_methods)"]
        );
    }

    #[test]
    fn a_lint_name_handed_to_a_macro_is_a_mention() {
        let src = "macro_rules! quiet { ($lint:meta) => { #[allow($lint)] fn f() {} } }\nquiet!(clippy::disallowed_types);\nquiet!(clippy::disallowed_type);";
        assert_eq!(
            found(src),
            vec!["mention(disallowed_types)", "mention(disallowed_types)"]
        );
    }

    #[test]
    fn a_name_in_a_deny_or_forbid_is_neither_a_suppression_nor_a_mention() {
        let src = "#![deny(clippy::disallowed_types)]\n#[forbid(clippy::disallowed_methods)]\n#[cfg_attr(test, deny(clippy::disallowed_type))]\nfn f() {}";
        assert!(found(src).is_empty(), "{:?}", found(src));
    }

    #[test]
    fn groups_that_contain_a_guarded_lint_are_found() {
        for (written, shown) in [
            ("clippy::all", "clippy::all"),
            ("clippy::style", "clippy::style"),
            ("warnings", "warnings"),
        ] {
            assert_eq!(
                found(&format!("#![allow({written})]")),
                vec![format!("allow({shown})")]
            );
        }
    }

    #[test]
    fn bare_group_names_are_read_as_the_clippy_groups() {
        // rustc maps an unknown bare name `X` to `clippy::X` when that lint or group exists.
        for (source, expected) in [
            (
                "#[allow(renamed_and_removed_lints, style)] fn f() {}",
                "allow(style)",
            ),
            ("#![allow(all)]", "allow(all)"),
            (
                "#[expect(style, reason = \"x\")] fn f() {}",
                "expect(style)",
            ),
            (
                "#[cfg_attr(clippy, allow(style))] fn f() {}",
                "allow(style)",
            ),
        ] {
            assert_eq!(found(source), vec![expected.to_owned()], "{source}");
        }
    }

    #[test]
    fn the_word_all_outside_a_lint_list_is_not_a_finding() {
        let src = "#[cfg(all(unix, not(windows)))]\nfn f() { let _ = [1].iter().all(|x| *x > 0); }\n#[allow(unused)] fn g() {}";
        assert!(found(src).is_empty(), "{:?}", found(src));
    }

    #[test]
    fn two_guarded_lints_in_one_attribute_are_two_findings() {
        assert_eq!(
            found("#[allow(clippy::disallowed_types, clippy::disallowed_methods)] fn f() {}"),
            vec!["allow(disallowed_types)", "allow(disallowed_methods)"]
        );
    }

    #[test]
    fn the_line_of_the_attribute_is_reported() {
        let hits = suppressions("fn a() {}\n\n#[allow(clippy::disallowed_types)]\nfn b() {}\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 3);
    }

    #[test]
    fn an_unterminated_attribute_is_still_read() {
        assert_eq!(
            found("#[allow(clippy::disallowed_types"),
            vec!["allow(disallowed_types)"]
        );
    }

    #[test]
    fn comments_and_strings_are_not_suppressions() {
        let src = r##"
// #[allow(clippy::disallowed_types)]
/// Never write `#[allow(clippy::all)]` here.
/* #![allow(warnings)] */
const A: &str = "#[allow(clippy::disallowed_methods)]";
const B: &str = r#"#[expect(clippy::all)]"#;
"##;
        assert!(found(src).is_empty(), "{:?}", found(src));
    }

    #[test]
    fn other_lints_and_stricter_levels_are_not_suppressions() {
        let src = r#"
#![allow(clippy::missing_panics_doc, clippy::expect_used, reason = "throwaway")]
#[allow(clippy::pedantic)]
#[allow(unused)]
#[allow(clippy::disallowed_names)]
#[allow(clippy::restriction)]
#[allow(rustdoc::all)]
#[warn(clippy::pedantic)]
#[deny(clippy::disallowed_types)]
#[forbid(clippy::disallowed_methods)]
#[deny(warnings)]
#[cfg_attr(test, deny(clippy::all))]
fn f() { let _ = Some(1).expect("clippy::all"); let _ = x.allow(1); }
"#;
        assert!(found(src).is_empty(), "{:?}", found(src));
    }

    #[test]
    fn empty_source_has_no_findings() {
        assert!(found("").is_empty(), "nothing to find in nothing");
    }

    fn gated(src: &str) -> Vec<bool> {
        suppressions(src).iter().map(|hit| hit.gated).collect()
    }

    #[test]
    fn only_a_direct_argument_of_the_audit_cfg_attr_is_gated() {
        let lints = "clippy::disallowed_types, clippy::disallowed_methods, reason = \"x\"";
        // The accepted form, and the same with other attributes next to the allow.
        assert_eq!(
            gated(&format!(
                "#![cfg_attr(not(pigeon_keys_audit), allow({lints}))]"
            )),
            [true, true]
        );
        assert_eq!(
            gated(&format!(
                "#[cfg_attr(\n  not( pigeon_keys_audit ),\n  derive(Debug),\n  allow({lints})\n)] fn f() {{}}"
            )),
            [true, true]
        );
        // Everything else is not gated.
        for src in [
            format!("#![allow({lints})]"),
            format!("#![cfg_attr(test, allow({lints}))]"),
            format!("#![cfg_attr(pigeon_keys_audit, allow({lints}))]"),
            format!("#![cfg_attr(not(pigeon_keys_audit_x), allow({lints}))]"),
            format!("#![cfg_attr(all(not(pigeon_keys_audit)), allow({lints}))]"),
            format!("#![cfg_attr(not(pigeon_keys_audit, test), allow({lints}))]"),
            format!("#![cfg_attr(not(pigeon_keys_audit), cfg_attr(test, allow({lints})))]"),
            format!("#![not(pigeon_keys_audit)]\n#![allow({lints})]"),
            format!("#![cfg(not(pigeon_keys_audit))]\n#![allow({lints})]"),
        ] {
            let flags = gated(&src);
            assert!(flags.iter().all(|flag| !flag), "{src}: {flags:?}");
        }
        // The gated attribute first, the plain one after it: only the first is gated.
        assert_eq!(
            gated(&format!(
                "#![cfg_attr(not(pigeon_keys_audit), allow({lints}))] #![allow({lints})]"
            )),
            [true, true, false, false]
        );
    }
}
