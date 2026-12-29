// SPDX-License-Identifier: AGPL-3.0-only
//! [`Rule::GeneratedCode`] (ADR 0013 section 3.8 rule 8): a workspace
//! member may have a build script only if [`APPROVED_BUILD_SCRIPTS`] lists it,
//! and what it generates is pinned.
//!
//! A build script can write Rust that the generator-trait scan ([`crate::rngimpl`]) never reads,
//! because the text is in no file of the crate; so the scripts themselves are a reviewed list.
//!
//! # What is checked
//!
//! A build script is a `custom-build` target in `cargo metadata`, so cargo
//! itself says which members have one (`build = "path"` and the default
//! `build.rs` alike). For every member:
//! - a build script is a violation unless the member has a row in
//!   [`APPROVED_BUILD_SCRIPTS`] whose `build_script` is exactly that file. A
//!   build script runs arbitrary code at build time and is the only source of
//!   `OUT_DIR` content, so listing the scripts also closes the dependency
//!   macro that includes the file where no source line shows it. The row says
//!   what the script generates and why that is no generator;
//! - an `include!` of an `OUT_DIR` file in non-test code is a violation unless
//!   the row lists that file in `generated_files` (the row pins the names: a
//!   new generated file is a row change, which is a reviewed change), and also
//!   when the member has no build script at all;
//! - the `OUT_DIR` form of `include!` is the only one the guard can place
//!   (`include!(concat!(env!("OUT_DIR"), "/file.rs"))`, see
//!   [`crate::srcscan`]); a reference the guard cannot resolve is a
//!   [`Rule::SourceScope`] violation already (an `env!` of another variable, a
//!   `concat!` of more parts, an `include!` inside a `macro_rules!` body). The
//!   shapes the scan no longer follows (an absolute path, a file outside the
//!   crate directory, a file a build script writes into `src/`) are row 6 of
//!   ADR 0029, bounded by the reviewed digest of every build
//!   script;
//! - the other way (a row, or a file of a row, the workspace no longer uses)
//!   is found by `tests/approved_lists.rs` on the real workspace, through
//!   [`Report::approvals_used`], so the list cannot go stale.
//!
//! `include_str!` and `include_bytes!` are data; the macros that parse text are the question of
//! [`crate::macrorng`]. Test code is exempt as for [`crate::rngimpl`], the build script never is.
//! The row is the review: the guard checks that the script is the listed one and that nothing else
//! is included, never what the script writes. A build script of a dependency is not read here: what
//! it generates is the code of that dependency.

use crate::error::Error;
use crate::metadata::{Member, array_field, string_array_field, string_field};
use crate::report::{Report, Rule};
use crate::tracked::resolve;
use std::collections::BTreeSet;
use std::path::Path;

/// A build script a member may have, and the Rust it may write for the member
/// to include from `OUT_DIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedBuildScript {
    /// The workspace crate.
    pub member: &'static str,
    /// The build script, relative to the crate directory with `/`.
    pub build_script: &'static str,
    /// The files the member may include from `OUT_DIR`, without a leading
    /// `/` (empty for a script that writes no Rust). A file nobody includes
    /// any more fails `tests/approved_lists.rs`.
    pub generated_files: &'static [&'static str],
    /// What the script generates and why it writes no generator.
    pub reason: &'static str,
    /// Where the claim can be checked.
    pub source: &'static str,
}

/// Every build script of the real workspace.
/// Starts with what the workspace holds; an addition needs a security
/// review, because a build script runs arbitrary code at build time.
pub const APPROVED_BUILD_SCRIPTS: &[ApprovedBuildScript] = &[
    ApprovedBuildScript {
        member: "pigeon-proto",
        build_script: "build.rs",
        generated_files: &[
            "pigeon.identity.v1.rs",
            "pigeon.directory.v0.rs",
            "pigeon.mailbox.v1.rs",
        ],
        reason: "prost-build writes the message types of proto/identity.proto, directory.proto \
             and mailbox_v1.proto (structs deriving prost::Message); the script reads only \
             those three files, runs protoc and writes nothing else",
        source: "crates/proto/build.rs (prost_build::compile_protos on the three .proto files); \
             the three include! sites in crates/proto/src/{mailbox_v1,identity_records,directory}.rs",
    },
    ApprovedBuildScript {
        member: "pigeon-macos",
        build_script: "build.rs",
        generated_files: &[],
        reason: "compiles crates/macos/swift into a static library, on a Mac only; writes no Rust",
        source: "crates/macos/build.rs; ADR 0004 section 15",
    },
];

/// The row for `member`, if any.
fn approved(member: &str) -> Option<&'static ApprovedBuildScript> {
    APPROVED_BUILD_SCRIPTS
        .iter()
        .find(|row| row.member == member)
}

/// The key a row whose build script the workspace has is recorded under in
/// [`Report::approvals_used`].
#[must_use]
pub fn script_key(row: &ApprovedBuildScript) -> String {
    format!("generated-code: {} {}", row.member, row.build_script)
}

/// The key a generated file of a row that a member includes is recorded under
/// in [`Report::approvals_used`].
#[must_use]
pub fn file_key(member: &str, generated_file: &str) -> String {
    format!("generated-code: {member} {generated_file}")
}

/// One `include!` of a file under `OUT_DIR` in non-test code.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OutDirInclude {
    /// The file that holds the `include!`, relative to the crate directory.
    pub(crate) file: String,
    /// 1-based line.
    pub(crate) line: usize,
    /// The path as written after `OUT_DIR`, e.g. `/gen.rs`.
    pub(crate) generated: String,
}

/// The build scripts of `member` (targets of kind `custom-build`), relative
/// to the crate directory with `/`; a path outside it is shown as it is.
pub(crate) fn build_scripts(member: &Member<'_>) -> Result<Vec<String>, Error> {
    let mut scripts = Vec::new();
    for target in array_field(member.package, "targets")? {
        if string_array_field(target, "kind")?.contains(&"custom-build") {
            let source = resolve(Path::new(string_field(target, "src_path")?));
            let shown = source.strip_prefix(&member.directory).unwrap_or(&source);
            scripts.push(shown.to_string_lossy().replace('\\', "/"));
        }
    }
    scripts.sort();
    Ok(scripts)
}

/// Checks the build script of `member` and the `OUT_DIR` includes found in it.
/// Records in [`Report::approvals_used`] the script a row approves and every
/// generated file of that row the member includes. A row nobody uses is not a
/// violation here (a fixture workspace is free to be named `pigeon-proto`);
/// `tests/approved_lists.rs` fails on a row the real workspace no longer uses.
///
/// # Errors
/// If the member's targets are malformed in the metadata.
pub(crate) fn check(
    member: &Member<'_>,
    includes: &BTreeSet<OutDirInclude>,
    report: &mut Report,
) -> Result<(), Error> {
    let scripts = build_scripts(member)?;
    let row = approved(member.name);
    let script_is_listed =
        row.is_some_and(|row| scripts.len() == 1 && scripts[0] == row.build_script);
    match (&scripts[..], row) {
        ([], _) => {}
        (_, Some(row)) if script_is_listed => {
            report.approvals_used.insert(script_key(row));
        }
        (_, row) => report.push(
            Rule::GeneratedCode,
            member.name,
            format!(
                "build script {}: {}; a build script runs arbitrary code at build time and can write Rust that no source scan reads, which the crate then includes from OUT_DIR, directly or through a macro of a dependency (ADR 0013 section 3.8 rule 8): review the script, then list it in APPROVED_BUILD_SCRIPTS (tools/guards/src/buildcode.rs) with a reason and a source",
                shown_scripts(&scripts),
                row.map_or_else(
                    || "the member has no row".to_owned(),
                    |row| format!("the row approves exactly {}", row.build_script)
                )
            ),
        ),
    }
    for out_dir_include in includes {
        let name = out_dir_include.generated.trim_start_matches('/');
        let listed = row.filter(|row| script_is_listed && row.generated_files.contains(&name));
        if listed.is_some() {
            report.approvals_used.insert(file_key(member.name, name));
            continue;
        }
        let reason = match row {
            Some(row) if script_is_listed => format!(
                "`{name}` is not among the files the row approves ({})",
                row.generated_files.join(", ")
            ),
            _ if scripts.is_empty() => "the member has no build script".to_owned(),
            _ => "its build script is not an approved one".to_owned(),
        };
        report.push(
            Rule::GeneratedCode,
            member.name,
            format!(
                "{}:{}: include! of \"{}\" from OUT_DIR pulls in Rust written by a build script, which no source scan reads; {reason} (ADR 0013 section 3.8 rule 8)",
                out_dir_include.file, out_dir_include.line, out_dir_include.generated
            ),
        );
    }
    Ok(())
}

fn shown_scripts(scripts: &[String]) -> String {
    if scripts.is_empty() {
        "(none: the crate has no build script)".to_owned()
    } else {
        scripts.join(", ")
    }
}

#[cfg(test)]
mod tests;
