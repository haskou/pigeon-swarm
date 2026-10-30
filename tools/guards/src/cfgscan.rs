// SPDX-License-Identifier: AGPL-3.0-only
//! Finds platform `cfg` in Rust source (spec §2.2: only `pigeon-platform`
//! may hold any; every other workspace member is scanned).
//!
//! Comments and the contents of string and char literals are blanked first
//! ([`crate::lexer`]), so a doc comment or a string that merely mentions
//! `cfg(target_os = …)` is not reported. On the remaining code it reports:
//! - every `cfg(…)`, `cfg!(…)` and the predicate of `cfg_attr(…)` that names
//!   a platform key (`target_*`, `unix`, `windows`), and
//! - any other use of a built-in target key (`target_os`, `target_arch`, …),
//!   which catches `cfg_aliases!`/`cfg_if!`-style macros.
//!
//! [`build_probes`] separately finds a build script (or any other file of the
//! crate) that reads the target platform from the environment
//! (`CARGO_CFG_TARGET_*`, `CARGO_CFG_UNIX`, `CARGO_CFG_WINDOWS`, `TARGET`) or
//! emits a custom cfg (`cargo:rustc-cfg`, `cargo::rustc-cfg`). That scan keeps
//! string literals, because those names only ever appear inside strings.
//!
//! # Known limitations
//!
//! The scan is lexical; it does not expand macros or run code. It cannot see:
//! - a platform cfg forwarded through a macro parameter where the platform
//!   name is a bare shorthand: `macro_rules! m { ($p:meta) => { #[cfg($p)]
//!   fn f() {} } }` used as `m!(unix)` or `m!(windows)` (a `target_*` key in
//!   the call, as in `m!(target_os = "linux")`, is still reported);
//! - a cfg wrapped by a macro of a dependency (for example a crate that
//!   exports `cfg_unix! { … }` or expands `cfg_if!` with its own names);
//! - any probe name or build directive assembled at run time: split across
//!   `concat!` pieces (`concat!("CARGO_CFG_", "TARGET_OS")`), built with
//!   `format!` (`println!("cargo::rustc-{}=lnx", "cfg")`), or matched by
//!   suffix while walking the environment (`key.ends_with("TARGET_OS")`).
//!   The adversarial fixture `assembled-build-probe` pins this down.
//!
//! `cfg_select!` (PS-802) fails closed. Its arms write the predicate before
//! `=>` instead of inside `cfg(…)`, so the predicate is checked directly and
//! a bare `unix` or `windows` arm is reported. Every `cfg_select` identifier
//! is a platform hit unless it is a fully parsed invocation (`cfg_select` `!`
//! a delimited body, every arm parsed) whose predicates contain no `$` and
//! name no platform key. A rename (`use std::cfg_select as pick`), a
//! re-export, a macro forwarding `cfg_select!{ $($t)* }`, a `$p:meta`
//! predicate, an unclosed body or an arm that does not parse could expand to
//! code this lexical scan cannot read, so each of them is reported. The
//! workspace uses `cfg_select` nowhere, so nothing current is flagged.
//!
//! Review catches these; the guard covers the direct forms.

mod select;

use crate::lexer::{
    is_ident_char, matching_paren, rustc_whitespace, strip_comments, strip_comments_and_literals,
};
use crate::rules::is_platform_cfg_ident;

/// Built-in `cfg` keys that describe the target platform.
const TARGET_KEYS: &[&str] = &[
    "target_abi",
    "target_arch",
    "target_endian",
    "target_env",
    "target_family",
    "target_feature",
    "target_has_atomic",
    "target_os",
    "target_pointer_width",
    "target_vendor",
];

/// One platform `cfg` found in a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfgHit {
    /// 1-based line number.
    pub line: usize,
    /// The source line, trimmed.
    pub text: String,
}

/// Identifiers in `chars`.
fn idents(chars: &[char]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for &character in chars {
        if is_ident_char(character) {
            current.push(character);
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// The predicate of a `cfg_attr(…)` body: everything before the first
/// top-level comma.
fn cfg_attr_predicate(body: &[char]) -> &[char] {
    let mut depth = 0usize;
    for (index, &character) in body.iter().enumerate() {
        match character {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return &body[..index],
            _ => {}
        }
    }
    body
}

/// Every line of `src` that holds a platform `cfg`, in order, once per line.
#[must_use]
pub fn platform_cfgs(src: &str) -> Vec<CfgHit> {
    let code: Vec<char> = strip_comments_and_literals(src).chars().collect();
    let mut hit_lines: Vec<usize> = Vec::new();
    let mut line = 1;
    let mut index = 0;
    while index < code.len() {
        let character = code[index];
        if character == '\n' {
            line += 1;
            index += 1;
            continue;
        }
        if !is_ident_char(character) || (index > 0 && is_ident_char(code[index - 1])) {
            index += 1;
            continue;
        }
        let start = index;
        while index < code.len() && is_ident_char(code[index]) {
            index += 1;
        }
        let ident: String = code[start..index].iter().collect();
        if (ident == "cfg" || ident == "cfg_attr")
            && let Some(end) = platform_predicate_end(&code, index, &ident)
        {
            // One hit for the whole predicate, on the `cfg` line.
            if hit_lines.last() != Some(&line) {
                hit_lines.push(line);
            }
            line += code[index..=end].iter().filter(|&&k| k == '\n').count();
            index = end + 1;
            continue;
        }
        if ident == "cfg_select" {
            match select::scan(&code, index) {
                select::ScanResult::Clean => {}
                select::ScanResult::Platform(arm_starts) => {
                    // The arm bodies stay in the scan: they may hold a nested
                    // `cfg` or a `target_*` key of their own.
                    for arm_start in arm_starts {
                        let newlines = code[index..arm_start]
                            .iter()
                            .filter(|&&k| k == '\n')
                            .count();
                        hit_lines.push(line + newlines);
                    }
                }
                select::ScanResult::Unparsed => hit_lines.push(line),
            }
        }
        if TARGET_KEYS.contains(&ident.as_str()) && hit_lines.last() != Some(&line) {
            hit_lines.push(line);
        }
    }
    // Arm predicates are recorded when the macro name is seen, before the
    // rest of the invocation, so the lines are not necessarily in order yet.
    hit_lines.sort_unstable();
    hit_lines.dedup();
    hits(src, hit_lines)
}

/// For a `cfg`/`cfg_attr` ending at `after_ident`: the index of the `)`
/// closing its predicate when that predicate names a platform key.
fn platform_predicate_end(code: &[char], after_ident: usize, ident: &str) -> Option<usize> {
    let mut open = after_ident;
    while open < code.len() && (code[open] == '!' || rustc_whitespace(code[open])) {
        open += 1;
    }
    if code.get(open) != Some(&'(') {
        return None;
    }
    let end = matching_paren(code, open)?;
    let body = &code[open + 1..end];
    let predicate = if ident == "cfg_attr" {
        cfg_attr_predicate(body)
    } else {
        body
    };
    idents(predicate)
        .iter()
        .any(|name| is_platform_cfg_ident(name))
        .then_some(end)
}

/// The hits for `lines` (1-based), with the trimmed source line as text.
fn hits(src: &str, lines: Vec<usize>) -> Vec<CfgHit> {
    let source_lines: Vec<&str> = src.lines().collect();
    lines
        .into_iter()
        .map(|line| CfgHit {
            line,
            text: source_lines
                .get(line - 1)
                .map_or(String::new(), |text| text.trim().to_owned()),
        })
        .collect()
}

/// Substrings (in code or literals, never comments) that read the target
/// platform in a build script or emit a custom cfg.
const PROBE_MARKERS: &[&str] = &[
    "CARGO_CFG_TARGET_",
    "CARGO_CFG_UNIX",
    "CARGO_CFG_WINDOWS",
    "rustc-cfg",
];

/// Whole string literals that read the platform: the target triple, and the
/// bare prefix used to walk every `CARGO_CFG_*` variable.
const PROBE_LITERALS: &[&str] = &["\"TARGET\"", "\"CARGO_CFG_\""];

/// Every line of `src` that reads the target platform from the build
/// environment or emits `rustc-cfg`, in order, once per line. Comments do
/// not count; string literals do.
#[must_use]
pub fn build_probes(src: &str) -> Vec<CfgHit> {
    let lines = strip_comments(src)
        .lines()
        .enumerate()
        .filter(|(_, code)| {
            PROBE_MARKERS.iter().any(|marker| code.contains(marker))
                || PROBE_LITERALS.iter().any(|marker| code.contains(marker))
        })
        .map(|(index, _)| index + 1)
        .collect();
    hits(src, lines)
}

#[cfg(test)]
mod tests {
    use super::{build_probes, platform_cfgs};

    fn lines(src: &str) -> Vec<usize> {
        platform_cfgs(src).into_iter().map(|hit| hit.line).collect()
    }

    #[test]
    fn finds_attribute_macro_and_cfg_attr_forms() {
        let src = "\
#[cfg(target_os = \"macos\")]
fn a() {}
#[cfg(all(unix, not(test)))]
fn b() {}
fn c() -> bool { cfg!(windows) }
#[cfg_attr(target_arch = \"wasm32\", allow(dead_code))]
fn d() {}
#![cfg(target_family = \"wasm\")]
#[cfg(any(feature = \"x\",
          target_pointer_width = \"64\"))]
fn e() {}
cfg_aliases::cfg_aliases! { web: { target_arch = \"wasm32\" } }
";
        assert_eq!(lines(src), vec![1, 3, 5, 6, 8, 9, 12]);
    }

    #[test]
    fn rustc_whitespace_between_cfg_and_its_parenthesis_does_not_hide_a_shorthand_key() {
        // PS-242 review r3: `unix` and `windows` are found only through the
        // predicate of a `cfg`, so the space between `cfg` and `(` must be
        // the one rustc skips (Pattern_White_Space), not Unicode White_Space:
        // `#[cfg<U+200E>(unix)]` compiles. A character rustc does not skip is
        // not valid Rust there and is not required to be seen.
        for (character, pattern, name) in crate::lexer::WHITESPACE_CORPUS {
            for key in ["unix", "windows"] {
                let attribute = format!("#[cfg{character}({key})]\nfn f() {{}}\n");
                let macro_call = format!("fn g() -> bool {{ cfg{character}!({key}) }}\n");
                let not_attribute = format!("#[cfg_attr{character}({key}, inline)]\nfn h() {{}}\n");
                for src in [attribute, not_attribute] {
                    assert_eq!(
                        platform_cfgs(&src).is_empty(),
                        !*pattern,
                        "{name} {key}: {src:?}"
                    );
                }
                // `cfg!` takes the same whitespace after its `!`.
                if *pattern {
                    assert!(!platform_cfgs(&macro_call).is_empty(), "{name} {key}");
                }
            }
        }
    }

    #[test]
    fn ignores_non_platform_cfg() {
        let src = "\
#[cfg(test)]
#[cfg(feature = \"web\")]
#[cfg(debug_assertions)]
#[cfg_attr(test, path = \"windows.rs\")]
#[cfg_attr(feature = \"x\", derive(Debug))]
fn f() { let my_cfg = 1; let unix_time = 2; let target = 3; }
";
        assert!(lines(src).is_empty(), "{:?}", platform_cfgs(src));
    }

    #[test]
    fn ignores_comments_and_literals() {
        let src = r###"
// #[cfg(target_os = "linux")]
/// Never write `#[cfg(windows)]` here.
/* outer /* nested cfg(unix) */ still comment cfg(target_os = "x") */
const A: &str = "cfg(target_os = \"linux\") \" cfg(unix)";
const B: &str = r#"cfg(windows) " cfg(unix)"#;
const C: &[u8] = br##"cfg(target_arch = "x86")"##;
const D: char = '"';
const E: char = '\'';
fn g<'a>(x: &'a str) -> &'a str { x }
"###;
        assert!(lines(src).is_empty(), "{:?}", platform_cfgs(src));
    }

    #[test]
    fn code_after_a_literal_is_still_scanned() {
        let src = "const Q: char = '\"';\n#[cfg(unix)]\nfn h() {}\n";
        assert_eq!(lines(src), vec![2]);
        let src = "let s = r#\"x\"#; #[cfg(windows)] fn i() {}\n";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn a_cfg_select_arm_with_bare_unix_is_a_platform_cfg() {
        let src = "\
cfg_select! {
    unix => { fn f() {} }
    _ => { fn f() {} }
}
";
        assert_eq!(lines(src), vec![2]);
    }

    #[test]
    fn a_cfg_select_arm_with_bare_windows_is_a_platform_cfg() {
        let src = "cfg_select! { windows => { fn f() {} } _ => { fn f() {} } }\n";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn a_cfg_select_arm_with_unix_nested_in_any_is_a_platform_cfg() {
        let src = "\
std::cfg_select! {
    any(unix, feature = \"x\") => { fn f() {} }
    all(windows, not(target_os = \"linux\")) => { fn f() {} }
    _ => { fn f() {} }
}
";
        assert_eq!(lines(src), vec![2, 3]);
    }

    #[test]
    fn a_path_qualified_std_cfg_select_is_scanned() {
        let src = "\
fn f() {
    std::cfg_select! {
        unix => { fn g() {} }
        _ => { fn g() {} }
    }
    core::cfg_select! {
        windows => { fn g() {} }
        _ => { fn g() {} }
    }
}
";
        assert_eq!(lines(src), vec![3, 7]);
    }

    #[test]
    fn a_cfg_select_with_parenthesis_or_bracket_delimiters_is_scanned() {
        let src = "\
core::cfg_select!( windows => { fn f() {} } _ => { fn f() {} } );
cfg_select![ unix => { fn f() {} } _ => { fn f() {} } ];
";
        assert_eq!(lines(src), vec![1, 2]);
    }

    #[test]
    fn a_cfg_select_with_only_feature_arms_is_not_a_platform_cfg() {
        let src = "\
cfg_select! {
    feature = \"x\" => { fn f() {} }
    test => { fn f() {} }
    _ => { fn f() {} }
}
";
        assert!(lines(src).is_empty(), "{:?}", platform_cfgs(src));
    }

    #[test]
    fn a_cfg_select_arm_body_naming_unix_in_a_string_or_ident_does_not_count_as_a_predicate() {
        let src = "\
cfg_select! {
    feature = \"x\" => { let unix = 1; let s = \"windows\"; }
    _ => { fn f() {} }
}
";
        assert!(lines(src).is_empty(), "{:?}", platform_cfgs(src));
    }

    #[test]
    fn a_cfg_select_target_os_arm_stays_reported() {
        let src = "\
cfg_select! {
    target_os = \"linux\" => { fn f() {} }
    _ => { fn f() {} }
}
";
        assert_eq!(lines(src), vec![2]);
    }

    #[test]
    fn an_expression_arm_with_bare_unix_is_a_platform_cfg() {
        // PS-802 review: the body is an expression, not a delimited group.
        let src = "cfg_select! { unix => 2, _ => 3 }\n";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn a_first_expression_arm_with_unix_is_a_platform_cfg() {
        let src = "\
cfg_select! {
    unix => if cfg!(feature = \"x\") { 1 } else { 2 },
    _ => 3,
}
";
        assert_eq!(lines(src), vec![2]);
    }

    #[test]
    fn a_renamed_cfg_select_import_is_a_platform_cfg() {
        let src = "use std::cfg_select as pick;\n";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn a_reexported_cfg_select_is_a_platform_cfg() {
        let src = "pub use core::cfg_select;\n";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn a_cfg_select_forwarded_by_macro_rules_is_a_platform_cfg() {
        let src = "\
macro_rules! forward {
    ($($token:tt)*) => { cfg_select! { $($token)* } };
}
";
        // Fail closed: the hit is the `cfg_select` token, on line 2.
        assert_eq!(lines(src), vec![2]);
    }

    #[test]
    fn a_cfg_select_passed_as_a_macro_argument_is_a_platform_cfg() {
        let src = "call!(cfg_select);\n";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn a_dollar_predicate_in_cfg_select_is_a_platform_cfg() {
        let src = "\
cfg_select! {
    $p:meta => { fn f() {} }
    _ => { fn f() {} }
}
";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn an_unclosed_cfg_select_is_a_platform_cfg() {
        let src = "\
cfg_select! {
    unix => { fn f() {} }
";
        assert_eq!(lines(src), vec![1]);
    }

    #[test]
    fn finds_build_script_probes() {
        let src = r#"
use std::env;
fn main() {
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let unix = env::var_os("CARGO_CFG_UNIX").is_some();
    let triple = env::var("TARGET").unwrap();
    println!("cargo::rustc-cfg=linux_like");
    println!("cargo:rustc-cfg=old_style");
    for (k, _) in env::vars().filter(|(k, _)| k.starts_with("CARGO_CFG_")) {}
}
"#;
        let lines: Vec<usize> = build_probes(src).into_iter().map(|hit| hit.line).collect();
        assert_eq!(lines, vec![4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn build_probes_assembled_at_run_time_are_a_known_limitation() {
        // Documented in the module docs; see fixtures/adversarial.
        let src = r#"
fn main() {
    for (key, _) in std::env::vars() {
        if key.ends_with("TARGET_OS") {}
    }
    println!("cargo::rustc-{}=lnx", "cfg");
}
"#;
        assert!(build_probes(src).is_empty(), "{:?}", build_probes(src));
    }

    #[test]
    fn build_probes_ignore_comments_and_harmless_directives() {
        let src = r#"
// env::var("CARGO_CFG_TARGET_OS")
/* println!("cargo::rustc-cfg=x"); */
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(has_x)");
    let profile = std::env::var("PROFILE");
    let _ = (profile, "TARGET_DIR");
}
"#;
        assert!(build_probes(src).is_empty(), "{:?}", build_probes(src));
    }
}
