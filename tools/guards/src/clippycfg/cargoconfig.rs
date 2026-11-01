// SPDX-License-Identifier: AGPL-3.0-only
//! The cargo config files of the repository: a closed list (PS-845, SL-PS845S2).
//!
//! Cargo reads `.cargo/config.toml` (and the older `.cargo/config`) from the directory it runs in and
//! from every ancestor, and almost any key of it can change what a build or a clippy run does:
//! `[alias] clippy = [..]` turns `cargo clippy` into a program that exits 0, `[env] RUSTC_BOOTSTRAP`
//! (plain, forced or crate-scoped) lets stable code enable `#![feature]`, `rustflags` (inline, per target
//! or in an `@argfile`), `build.rustc-wrapper`, `build.rustc` and `include = [..]` do the same through
//! another door. A text rule over the keys is a chase of spellings: cargo decodes escapes, quoted keys,
//! includes and argument files that no scan reads. So the repository keeps no config file at all, except
//! the exact paths of [`LISTED_CARGO_CONFIGS`] and the planted trees of
//! [`super::EXEMPT_FIXTURE_TREES`], and `tools/guards/keylint/run.sh` asks cargo itself (`cargo config
//! get`) what it decodes at the repository root, which must be nothing (its `cargo-config` stage).
//!
//! The walk covers the whole repository (not only `tools/`), skipping only `.git` at the root, a `target`
//! directory at a crate root and the exempt fixture trees. A finding is: a file named `config` or
//! `config.toml` in a directory named `.cargo` that is not on the list; a symbolic link named `.cargo`,
//! or one named `config` or `config.toml` inside a `.cargo` directory (the walk does not follow links, so
//! it would not see what cargo reads through it); and a listed path that does not exist (stale row).

use super::TOOLING_LABEL_WORKSPACE;
use crate::error::{Error, FileAction};
use crate::report::{Report, Rule};
use crate::scope;
use std::path::{Path, PathBuf};

/// The cargo config files that may exist, by exact path relative to the repository root. A row is a
/// reviewed change: the file applies to every cargo command run in its directory or below.
/// `spikes/s1` is a stand-alone spike workspace that the gates never build.
pub const LISTED_CARGO_CONFIGS: &[&str] = &["spikes/s1/.cargo/config.toml"];

/// File names cargo reads as a config file from a `.cargo` directory.
const CONFIG_NAMES: [&str; 2] = ["config", "config.toml"];

/// The directory name cargo reads config files from.
const CONFIG_DIRECTORY: &str = ".cargo";

/// Reports every cargo config file of the repository at `root` that is not on the list, every link
/// that hides one, and (when `guard_present`, which is a workspace that holds the guard tool) every
/// listed path that is gone. `exempt` are the resolved exempt fixture trees.
///
/// # Errors
/// If a directory cannot be listed or inspected.
pub(super) fn check(
    root: &Path,
    exempt: &[PathBuf],
    guard_present: bool,
    report: &mut Report,
) -> Result<(), Error> {
    let mut found = Found::default();
    walk(root, root, exempt, &mut found)?;
    for path in &found.links {
        push(
            report,
            &shown(root, path),
            "a symbolic link that cargo would follow to a config file: the clippy-cfg scan does not follow links, so it cannot see what cargo reads through it",
        );
    }
    for path in &found.configs {
        let shown_path = shown(root, path);
        if !LISTED_CARGO_CONFIGS.contains(&shown_path.as_str()) {
            push(
                report,
                &shown_path,
                "a cargo config file that is not on LISTED_CARGO_CONFIGS (tools/guards/src/clippycfg/cargoconfig.rs): cargo reads any key of it (alias, env, rustflags, wrappers, include) in every command run below this directory, so the clippy run and the product build could differ; keep the setting in a manifest or the justfile, or add a reviewed row",
            );
        }
    }
    if guard_present {
        for row in LISTED_CARGO_CONFIGS {
            let path = root.join(row);
            let is_file = std::fs::symlink_metadata(&path).is_ok_and(|kind| kind.is_file());
            if !is_file {
                push(
                    report,
                    row,
                    "a row of LISTED_CARGO_CONFIGS (tools/guards/src/clippycfg/cargoconfig.rs) names a file that does not exist; remove the row",
                );
            }
        }
    }
    Ok(())
}

fn push(report: &mut Report, file: &str, detail: &str) {
    report.push(
        Rule::ClippyCfg,
        TOOLING_LABEL_WORKSPACE,
        format!("{file}: {detail}"),
    );
}

/// What the walk found.
#[derive(Default)]
struct Found {
    configs: Vec<PathBuf>,
    links: Vec<PathBuf>,
}

fn walk(root: &Path, directory: &Path, exempt: &[PathBuf], found: &mut Found) -> Result<(), Error> {
    let at_crate_root = directory.join("Cargo.toml").is_file();
    let inside_config_directory = directory
        .file_name()
        .is_some_and(|name| name == CONFIG_DIRECTORY);
    let entries = std::fs::read_dir(directory)
        .map_err(|source| Error::io(FileAction::List, directory, source))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::io(FileAction::List, directory, source))?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let kind = std::fs::symlink_metadata(&path)
            .map_err(|source| Error::io(FileAction::Inspect, &path, source))?;
        let is_config_name = inside_config_directory && CONFIG_NAMES.contains(&name.as_str());
        if kind.is_symlink() {
            if name == CONFIG_DIRECTORY || is_config_name {
                found.links.push(path);
            }
        } else if kind.is_dir() {
            let skip = (directory == root && name == ".git")
                || (name == "target" && at_crate_root)
                || exempt.contains(&scope::resolve(&path));
            if !skip {
                walk(root, &path, exempt, found)?;
            }
        } else if is_config_name {
            found.configs.push(path);
        }
    }
    Ok(())
}

fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
