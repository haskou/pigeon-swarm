// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::ClippyCfg`] (PS-845, SL-PS833 follow-up 1): nothing in the repository may depend on the
//! `clippy` cfg atom.
//!
//! # The escape
//!
//! `clippy-driver` sets `--cfg clippy` on the crates it checks and cargo does not for the product
//! build. So `#[cfg(not(clippy))] fn f() { banned_call() }` next to a `#[cfg(clippy)]` twin passes
//! `clippy -D warnings` (clippy reads the twin) while the product builds the banned call, and every
//! lint, `disallowed-*` ban and guard that rests on clippy is blind there. Nothing in the compiler
//! can hold this: `clippy` is one of the names rustc itself lists as well known, so
//! `unexpected_cfgs` never refuses it (probed with rustc 1.99.1), and `-D warnings` is the check the
//! escape passes. The artifact is cfg configuration, which is text, so the holder is a text rule.
//!
//! # What is refused
//!
//! - Rust source, every `.rs` file of every workspace member (platform included, tests, examples
//!   and build scripts too) and of every package of the tooling workspaces under `tools/`: the
//!   identifier `clippy` anywhere except the two allowed forms ([`atom`]): a lint path in the lint
//!   list of `allow`, `warn`, `deny`, `forbid` or `expect` (directly or inside `cfg_attr`), or the
//!   path of a `#[clippy::tool]` attribute, both outside every macro call and macro definition.
//!   That closes `cfg`, `cfg_attr`, `cfg!`, `cfg_select!`, `all`/`any`/`not` at any depth,
//!   `r#clippy`, `clippy = "x"`, spacing, a macro that takes the name from its arguments or from a
//!   path, bang substitution, and a lint path in a `macro_rules!`, `macro` or `macro_attr` rule.
//! - Tooling scope is what cargo says, not what a directory walk sees ([`tooling`]): the packages
//!   of `cargo metadata --no-deps --offline` of every manifest under `tools/`, each scanned like a
//!   member (every target source path, every file the module tree, `#[path]` and `include!`
//!   reach, whatever its extension, and every other `.rs` file below the crate). Only the
//!   crate-root `target/` is pruned. The one exemption is a closed list of exact fixture trees
//!   ([`EXEMPT_FIXTURE_TREES`]), never a directory name, and a package, a target or a reference
//!   that reaches one is a finding.
//! - Build scripts: a string that names `clippy` (the `cargo:` and `cargo::` forms of `rustc-cfg`
//!   and `rustc-check-cfg`, byte and C strings, escapes, `concat!`) ([`literals`]); a build script
//!   is one file, so a `mod`, `#[path]` or `include!` in it is refused; and every build script of
//!   the repository, of a member or of a tooling package, has a reviewed SHA-256 row
//!   ([`scripts`]). The digest is the holder: a script can detect a clippy run (cargo passes it
//!   `RUSTC_WORKSPACE_WRAPPER`) and emit a custom cfg, or assemble a directive at run time, and no
//!   scan reads that. An edit of `crates/proto/build.rs` or of the keylint driver's `build.rs` is
//!   therefore a reviewed change of its row.
//! - Manifests and cargo config files: a `cfg(…)` group that names `clippy` or holds an escape, and a
//!   backslash in any basic string (key, header or value, so no name is spelled by an escape)
//!   ([`manifest`]).
//! - Cargo config files, repository-wide: none may exist except the exact paths of a closed list and
//!   the exempt fixture trees; a `.cargo` link, a stale row and a config below any directory are
//!   findings ([`cargoconfig`]). What a config can say (alias, `[env]`, rustflags, wrappers, `include`)
//!   is not scanned key by key: `tools/guards/keylint/run.sh` has cargo decode the configuration at the
//!   repository root and requires it to be empty.
//! - Feature gates: every `feature(..)` of an attribute, however written, except one reviewed row
//!   ([`features`]); a nightly `macro_attr` or `macro_derive` rule would otherwise split the atom out
//!   of an allowed lint attribute.
//! - Build scripts are identified from the custom-build targets of the metadata, whatever the
//!   manifest calls them (a quoted `"build" = "gen.rs"` key included), so the digest row, the
//!   string scan and the one-file rule apply to each.
//!
//! `--cfg clippy` in a compiler flag is not refused: a flag applies to every build that carries it,
//! so it sets the atom for the product build too, and then both builds read the same code.
//!
//! # Outside this rule
//!
//! A procedural macro from a dependency can build the identifier (`paste!`-style joining) or rewrite
//! an attribute into `cfg(not(clippy))`; its output is in no file this rule reads. No member or
//! tooling crate has such a dependency today (checked when the rule was written). Holding it needs
//! a reviewed list of the procedural-macro packages in the closure of the members, which is its own
//! rule over `cargo metadata`; it is covered by card PS-855 (P0).

mod atom;
mod cargoconfig;
mod features;
mod literals;
mod manifest;
mod scripts;
mod tooling;

pub use cargoconfig::LISTED_CARGO_CONFIGS;
pub use features::{ALLOWED_FEATURE_GATES, allowed_gates};
pub use scripts::{REVIEWED_BUILD_SCRIPTS, ReviewedScript};
pub use tooling::EXEMPT_FIXTURE_TREES;

pub(crate) use tooling::check as check_tooling;

/// Who a finding of the repository-wide cargo config walk is reported under.
const TOOLING_LABEL_WORKSPACE: &str = "(workspace)";

use crate::lexer::{self, is_ident_char};
use crate::report::{Report, Rule};

/// One place a file depends on the atom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// 1-based line.
    pub line: usize,
    /// What is wrong.
    pub detail: String,
}

/// Every dependence on the atom in Rust source, and every feature gate (no file may enable one).
/// `build_script` is true for a build script and for the files it pulls in, which are also read for
/// directives ([`literals`]).
#[must_use]
pub fn source_findings(src: &str, build_script: bool) -> Vec<Finding> {
    source_findings_with_gates(src, build_script, &[])
}

/// [`source_findings`] for a file that has a row in [`ALLOWED_FEATURE_GATES`]: `allowed_gates` are the
/// gates the row names.
#[must_use]
pub fn source_findings_with_gates(
    src: &str,
    build_script: bool,
    allowed_gates: &[&str],
) -> Vec<Finding> {
    let tokens = lexer::tokens(src);
    let mut found = atom::findings(&tokens);
    found.extend(features::findings(&tokens, allowed_gates));
    if build_script {
        let chars: Vec<char> = lexer::strip_comments(src).chars().collect();
        found.extend(literals::findings(&chars, &tokens));
    }
    found.sort_by_key(|finding| finding.line);
    found.dedup();
    found
}

/// Every `cfg(…)` group of a manifest or cargo config file that depends on the atom.
#[must_use]
pub fn manifest_findings(text: &str) -> Vec<Finding> {
    manifest::findings(text)
}

/// The feature gates that `src` enables, as the allowlist stale check reads them.
pub(crate) fn declared_gates(src: &str) -> Vec<String> {
    features::declared_gates(&lexer::tokens(src))
}

/// Reports the findings of one source file of the crate `crate_name`; `relative_path` is relative
/// to the crate directory, or to the repository root when `tooling` (the allowlist of feature gates
/// is by path from the repository root, and never matches a member's file).
pub(crate) fn check_source(
    crate_name: &str,
    relative_path: &str,
    src: &str,
    build_script: bool,
    tooling: bool,
    report: &mut Report,
) {
    let allowed = if tooling {
        features::allowed_gates(relative_path)
    } else {
        &[]
    };
    for finding in source_findings_with_gates(src, build_script, allowed) {
        report.push(
            Rule::ClippyCfg,
            crate_name,
            format!("{relative_path}:{}: {}", finding.line, finding.detail),
        );
    }
}

/// Reports a build script that pulls in code (`mod`, `#[path]`, `include!`): the reviewed digest of
/// [`scripts`] covers one file, so a second file would be unpinned code of the script.
pub(crate) fn check_build_script_reference(
    crate_name: &str,
    shown: &str,
    line: usize,
    form: &str,
    report: &mut Report,
) {
    report.push(
        Rule::ClippyCfg,
        crate_name,
        format!(
            "{shown}:{line}: a build script is one file: this {form} pulls in code that no reviewed digest covers"
        ),
    );
}

/// Reports compiled code that reaches an exempt fixture tree of the tooling scan: the tree is
/// skipped because nothing compiles it, so a `mod`, `#[path]`, `include!` or target that points
/// into it would hide compiled code from every scan above.
pub(crate) fn check_exempt_reference(
    crate_name: &str,
    shown: &str,
    line: usize,
    form: &str,
    report: &mut Report,
) {
    report.push(
        Rule::ClippyCfg,
        crate_name,
        format!(
            "{shown}:{line}: this {form} reaches an exempt fixture tree: those trees are not scanned because nothing compiles them, so compiled code must not live there"
        ),
    );
}

/// Reports the findings of one manifest or config file, shown as `shown`.
pub(crate) fn check_manifest(label: &str, shown: &str, text: &str, report: &mut Report) {
    for finding in manifest_findings(text) {
        report.push(
            Rule::ClippyCfg,
            label,
            format!("{shown}:{}: {}", finding.line, finding.detail),
        );
    }
}

/// True when `word` stands in `text` between two characters that cannot be part of an identifier.
fn contains_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(start, _)| {
        !text[..start].chars().next_back().is_some_and(is_ident_char)
            && !text[start + word.len()..]
                .chars()
                .next()
                .is_some_and(is_ident_char)
    })
}

#[cfg(test)]
mod tests;
