// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::ClippyCfg`]: nothing in the repository may depend on the `clippy` cfg atom.
//!
//! `clippy-driver` sets `--cfg clippy` and cargo does not for the product build, so a
//! `#[cfg(not(clippy))]` banned call with a `#[cfg(clippy)]` twin passes `clippy -D warnings` while
//! the product builds it. The compiler cannot hold this, so the holders are text rules and digests:
//! - Rust source, every tracked `*.rs` of a member and of `tools/` outside the exempt trees: the
//!   identifier `clippy` inside an attribute or a `cfg!`, `cfg_select!` or `cfg_if!` ([`scan`]);
//! - every tracked manifest and `.cargo` config file: a `cfg(…)` naming `clippy` ([`manifest`]);
//! - no `.cargo` entry anywhere outside the exempt trees ([`cargoconfig`]), and the stable
//!   `cargo config get` decodes to `{}` at the repository root ([`decoded_keys`], run by the test
//!   `the_real_repository_decodes_an_empty_cargo_config`);
//! - a reviewed SHA-256 row for every build script ([`scripts`]) and tooling `Cargo.lock`, and no
//!   `paste`, `pastey` or `rustversion` in a lock ([`locks`]).
//!
//! What no file shows (a macro that builds the name, a string a dependency macro parses, an escape
//! in a manifest string) is row 6 of ADR 0029; the `[bans] allow` list of `deny.toml` with the
//! macro-export census (`just census`) holds dependency macros. Update procedure: read the release of a new package or version for macro claims, then add the reviewed row.

mod cargoconfig;
mod locks;
mod manifest;
mod scan;
mod scripts;
mod tooling;

pub use cargoconfig::decoded_keys;
pub use locks::{FORBIDDEN_PACKAGES, REVIEWED_TOOLING_LOCKS, ReviewedLock};
pub use scripts::{REVIEWED_BUILD_SCRIPTS, ReviewedScript};
pub use tooling::EXEMPT_FIXTURE_TREES;

pub(crate) use tooling::check as check_tooling;

/// Who a finding of the repository-wide cargo config walk is reported under.
const TOOLING_LABEL_WORKSPACE: &str = "(workspace)";

use crate::lexer;
use crate::report::{Report, Rule};

/// One place a file depends on the atom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// 1-based line.
    pub line: usize,
    /// What is wrong.
    pub detail: String,
}

/// Every `clippy` token of Rust source `src` in an attribute or a cfg macro that names no path
/// (the rule of `scan.rs`).
#[must_use]
pub fn source_findings(src: &str) -> Vec<Finding> {
    scan::findings(&lexer::tokens(src), false)
}

/// Every `cfg(…)` group of a manifest or cargo config file that depends on the atom.
#[must_use]
pub fn manifest_findings(text: &str) -> Vec<Finding> {
    manifest::findings(text)
}

/// Reports the findings of one Rust source file of `crate_name`, shown as `relative_path`.
pub(crate) fn check_source(crate_name: &str, relative_path: &str, src: &str, report: &mut Report) {
    let release_guard_file = scan::is_release_guard_file(crate_name, relative_path);
    for finding in scan::findings(&lexer::tokens(src), release_guard_file) {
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

#[cfg(test)]
mod tests;
