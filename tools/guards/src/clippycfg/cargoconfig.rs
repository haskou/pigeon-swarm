// SPDX-License-Identifier: AGPL-3.0-only
//! The cargo config files of the repository: there are none.
//!
//! Cargo reads `.cargo/config.toml` (and the older `.cargo/config`) from the directory it runs in and
//! from every ancestor, and almost any key of it can change what a build or a clippy run does:
//! `[alias] clippy = [..]` turns `cargo clippy` into a program that exits 0, `[env] RUSTC_BOOTSTRAP`
//! (plain, forced or crate-scoped) lets stable code enable `#![feature]`, `rustflags` (inline, per target
//! or in an `@argfile`), `build.rustc-wrapper`, `build.rustc` and `include = [..]` do the same through
//! another door. A text rule over the keys is a chase of spellings: cargo decodes escapes, quoted keys,
//! includes and argument files that no scan reads. So the repository keeps no config file at all, except
//! the planted trees of [`super::EXEMPT_FIXTURE_TREES`], and [`decoded_keys`] asks cargo itself
//! (`cargo config get`) what it decodes at the repository root, which must be nothing; that also
//! reads the files of the ancestors of the root and of `$CARGO_HOME`, which no walk of the
//! repository sees. Only key paths are kept, never a value: a config can hold a token. A setting
//! that a command needs goes in a manifest, the justfile or an environment variable of that
//! command.
//!
//! The walk reads the file system, not the index of git: cargo loads a config that is on disk whether
//! or not git tracks it, so an untracked or ignored file is a finding too, and a finding can only make
//! the gate fail, never pass. It covers the whole repository (not only `tools/`), skipping only `.git`
//! at the root, a `target` directory at a crate root and the exempt fixture trees. A finding is: any
//! entry (file, directory or link) of a directory named `.cargo`, whatever its name; or a symbolic
//! link named `.cargo` (the walk does not follow links, so it would not see what cargo reads through
//! it).
//!
//! Every entry is refused, not only the names `config` and `config.toml`, because a name compare
//! cannot say which spellings a case-folding checkout resolves to them: APFS applies a full case
//! fold, so `con` plus U+FB01 plus `g.toml` opens as `config.toml` on macOS and the Linux cargo
//! ignores it. For the directory name `.cargo`, the compare drops every non-ASCII character and
//! ignores ASCII case. No other non-ASCII code point folds or upcases to `c`, `a`, `r`, `g` or `o`
//! (NFD plus full case folding reaches ASCII only from U+00DF, U+017F, U+1E9E, U+037E, U+1FEF, U+212A
//! and U+FB00 to U+FB06, none of them a letter of the name), and the characters that HFS+ ignores in
//! a name (U+200C to U+200F, U+202A to U+202E, U+206A to U+206F, U+FEFF) are non-ASCII, so what the
//! compare accepts is a superset of every spelling of `.cargo` on those file systems.

use super::TOOLING_LABEL_WORKSPACE;
use crate::error::{Error, FileAction};
use crate::report::{Report, Rule};
use crate::tracked::resolve;
use serde_json::Value;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The directory name cargo reads config files from.
const CONFIG_DIRECTORY: &str = ".cargo";

/// Reports every entry of a `.cargo` directory of the repository at `root` and every link that hides one.
/// `exempt` are the resolved exempt fixture trees.
///
/// # Errors
/// If a directory cannot be listed or inspected.
pub(super) fn check(root: &Path, exempt: &[PathBuf], report: &mut Report) -> Result<(), Error> {
    let mut found = Found::default();
    walk(root, root, exempt, &mut found)?;
    for path in &found.links {
        push(
            report,
            &shown(root, path),
            "a symbolic link that cargo would follow to a config file: the clippy-cfg scan does not follow links, so it cannot see what cargo reads through it",
        );
    }
    for path in &found.entries {
        push(
            report,
            &shown(root, path),
            "an entry of a `.cargo` directory below the repository root: no cargo config file may exist there, and a file system that folds names can resolve any other name to one; cargo reads any key of a config (alias, env, rustflags, wrappers, include) in every command run below this directory, so the clippy run and the product build could differ; put the setting in a manifest, in the justfile or in an environment variable of the command",
        );
    }
    Ok(())
}

/// The key paths (`build.rustflags`, `alias.clippy`) that the stable `cargo config get` decodes at
/// `root`, with `environment` added to the variables of this process; empty when it decodes `{}`.
/// `config get` is unstable: the stable cargo runs it only with `RUSTC_BOOTSTRAP`, set on this one
/// command.
///
/// # Errors
/// If cargo cannot be started, `config get` fails (its error text is not repeated: it can quote a
/// config line), or its output is not a JSON object.
pub fn decoded_keys(root: &Path, environment: &[(&str, &OsStr)]) -> Result<Vec<String>, Error> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .args(["-Zunstable-options", "config", "get", "--format", "json"])
        .current_dir(root)
        .env("RUSTC_BOOTSTRAP", "1")
        .envs(environment.iter().copied());
    let output = command.output().map_err(Error::CargoNotStarted)?;
    if !output.status.success() {
        return Err(Error::CargoConfigFailed {
            root: root.to_owned(),
            status: output.status.to_string(),
        });
    }
    keys_of(&output.stdout)
}

/// The key paths of the JSON object `json` that `cargo config get --format json` printed.
pub(super) fn keys_of(json: &[u8]) -> Result<Vec<String>, Error> {
    let top: serde_json::Map<String, Value> =
        serde_json::from_slice(json).map_err(Error::CargoConfigNotJson)?;
    let mut keys = Vec::new();
    for (name, value) in &top {
        collect_keys(value, name, &mut keys);
    }
    Ok(keys)
}

/// Adds the path of every leaf below `value` (an empty table is a leaf: the table itself is set).
fn collect_keys(value: &Value, path: &str, keys: &mut Vec<String>) {
    match value {
        Value::Object(table) if !table.is_empty() => {
            for (name, inner) in table {
                collect_keys(inner, &format!("{path}.{name}"), keys);
            }
        }
        _ => keys.push(path.to_owned()),
    }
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
    entries: Vec<PathBuf>,
    links: Vec<PathBuf>,
}

fn walk(root: &Path, directory: &Path, exempt: &[PathBuf], found: &mut Found) -> Result<(), Error> {
    let at_crate_root = directory.join("Cargo.toml").is_file();
    let inside_config_directory = directory.file_name().is_some_and(is_config_directory_name);
    let entries = std::fs::read_dir(directory)
        .map_err(|source| Error::io(FileAction::List, directory, source))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::io(FileAction::List, directory, source))?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let name = path.file_name().unwrap_or_default().to_owned();
        let kind = std::fs::symlink_metadata(&path)
            .map_err(|source| Error::io(FileAction::Inspect, &path, source))?;
        if kind.is_symlink() {
            if inside_config_directory || is_config_directory_name(&name) {
                found.links.push(path);
            }
        } else if kind.is_dir() {
            if exempt.contains(&resolve(&path)) {
                continue;
            }
            if inside_config_directory {
                found.entries.push(path);
            } else if !((directory == root && name == ".git")
                || (name == "target" && at_crate_root))
            {
                walk(root, &path, exempt, found)?;
            }
        } else if inside_config_directory {
            found.entries.push(path);
        }
    }
    Ok(())
}

/// Whether `name` is the directory cargo reads config files from: the name without its non-ASCII
/// characters equals `.cargo` in any ASCII case (see the module doc for why this covers the spellings
/// that case-folding file systems resolve to it).
fn is_config_directory_name(name: &OsStr) -> bool {
    let ascii: String = name
        .to_string_lossy()
        .chars()
        .filter(char::is_ascii)
        .collect();
    ascii.eq_ignore_ascii_case(CONFIG_DIRECTORY)
}

fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
