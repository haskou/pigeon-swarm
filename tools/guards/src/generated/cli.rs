// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-guards clippy-sets <check|write> --root <dir> --stores <dir>
//! --sysroot <dir> --nightly <date>` and `clippy-sets plan --root <dir>`: the
//! commands `tools/guards/clippy-sets.sh` runs inside the nightly image on a
//! snapshot of the repository.

use super::block::Table;
use super::docs;
use super::error::GenError;
use super::exclusions::EXCLUDED_TRAITS;
use super::regen::{Inputs, differences, regenerate};
use super::{stamp, triples};
use std::path::{Path, PathBuf};

/// What the command did.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// `check`: the committed text equals the regenerated one.
    Clean,
    /// `check`: these tables differ.
    Differs(Vec<String>),
    /// `write`: the list was rewritten.
    Written,
    /// `plan`, `docs-manifest` and `docs-lock`: lines for the script to print.
    Plan(Vec<String>),
}

fn read(path: &Path) -> Result<String, GenError> {
    std::fs::read_to_string(path).map_err(|source| GenError::Io {
        path: path.to_owned(),
        source,
    })
}

fn option(args: &[String], name: &str) -> Result<PathBuf, GenError> {
    let position = args
        .iter()
        .position(|arg| arg == name)
        .ok_or_else(|| GenError::malformed(format!("clippy-sets: missing {name}")))?;
    args.get(position + 1)
        .map(PathBuf::from)
        .ok_or_else(|| GenError::malformed(format!("clippy-sets: {name} needs a value")))
}

/// Runs the command with the arguments after `clippy-sets`.
///
/// # Errors
/// On a bad command line, an unreadable input or a selector that fails.
pub fn run(args: &[String]) -> Result<Outcome, GenError> {
    let mode = args.first().map(String::as_str).unwrap_or_default();
    if mode == "plan" {
        return plan(&option(args, "--root")?);
    }
    if mode == "docs-manifest" {
        let root = option(args, "--root")?;
        let package = option(args, "--package")?.to_string_lossy().into_owned();
        let version = option(args, "--version")?.to_string_lossy().into_owned();
        let extra = option(args, "--features")
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        let manifest = docs::manifest(&root, &package, &version, &extra)?;
        return Ok(Outcome::Plan(vec![manifest]));
    }
    if mode == "docs-lock" {
        docs::check_lock(&option(args, "--root")?, &option(args, "--scratch")?)?;
        return Ok(Outcome::Plan(Vec::new()));
    }
    if mode != "check" && mode != "write" {
        return Err(GenError::malformed(
            "clippy-sets: the mode is `check`, `write` or `plan`",
        ));
    }
    let root = option(args, "--root")?;
    let stores = option(args, "--stores")?;
    let sysroot = option(args, "--sysroot")?;
    let nightly = option(args, "--nightly")?.to_string_lossy().into_owned();
    let list_path = root.join(crate::clippybans::LIST_PATH);
    let list = read(&list_path)?;
    let lock = read(&root.join("Cargo.lock"))?;
    let toolchain = read(&root.join("rust-toolchain.toml"))?;
    let tool_files = stamp::tool_files(&root).map_err(GenError::malformed)?;
    let metadata = stamp::resolved_metadata(&root).map_err(GenError::malformed)?;
    let regenerated = regenerate(&Inputs {
        list: &list,
        lock: &lock,
        toolchain: &toolchain,
        nightly: &nightly,
        stores: &stores,
        sysroot: &sysroot,
        metadata: &metadata,
        tool_files: &tool_files,
        exclusions: EXCLUDED_TRAITS,
    })?;
    if mode == "write" {
        std::fs::write(&list_path, regenerated).map_err(|source| GenError::Io {
            path: list_path,
            source,
        })?;
        return Ok(Outcome::Written);
    }
    let differing = differences(&list, &regenerated);
    Ok(if differing.is_empty() {
        Outcome::Clean
    } else {
        Outcome::Differs(differing)
    })
}

/// What `cargo doc` has to run: for each closure table, `label|extra
/// features|triples|package|version` (condition C3).
fn plan(root: &Path) -> Result<Outcome, GenError> {
    let list = read(&root.join(crate::clippybans::LIST_PATH))?;
    let (_, segments) = super::split(&list).map_err(|problem| {
        GenError::malformed(format!(
            "clippy-bans.toml:{}: {}",
            problem.line, problem.reason
        ))
    })?;
    let mut lines = Vec::new();
    for segment in segments {
        let Table::Closure(closure) = segment.table else {
            continue;
        };
        let built = triples::expand(closure.triples.as_deref().unwrap_or("all"))
            .map_err(GenError::malformed)?;
        lines.push(format!(
            "{}|{}|{}|{}|{}",
            closure.member,
            closure.extra_features.unwrap_or_default(),
            built.join(","),
            closure.docs_package,
            closure.docs_version,
        ));
    }
    Ok(Outcome::Plan(lines))
}
