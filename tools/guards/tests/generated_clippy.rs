// SPDX-License-Identifier: AGPL-3.0-only
//! The generated blocks of `tools/guards/clippy-bans.toml` (PS-771) against the
//! real clippy (SL-PS771H conditions C7 and C8): a path that names nothing
//! forbids nothing and says so only in a warning that `-D warnings` does not
//! turn into a failure.
//!
//! `fixtures/generated/workspace` has one member per version family. Each
//! member's `clippy.toml` holds every entry of the blocks whose package and
//! version its closure loads (staged blocks included: the entries are put in
//! by the test, as an applying card would), so:
//! - no clippy warning at all (an entry that does not resolve on the stable
//!   compiler in a unit that loads that version fails the test);
//! - the planted use of each member fires its entry (an applied block bans).
//!
//! A path of a block is not tried in a unit that does not load the block's
//! version: that is what the closure rule of the list does for a real member.

use pigeon_guards::clippybans::{
    ARRAY_KEYS, Kind, Lint, Run, locked_closure, parse_list, read_clippy_json, render_array,
};
use pigeon_guards::generated::Table;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/generated")
}

/// `(member, paths its planted code uses that must fire)`.
const MEMBERS: [(&str, &[&str]); 6] = [
    (
        "digest010",
        &[
            "digest::Digest::new",
            "digest::Digest::update",
            "digest::Digest::finalize",
        ],
    ),
    (
        "digest011",
        &[
            "digest::Digest::new",
            "digest::Digest::update",
            "digest::Digest::finalize",
        ],
    ),
    ("rand09", &["rand::rng", "getrandom::fill"]),
    ("rand010", &["rand::random", "getrandom::fill"]),
    (
        "randcore06",
        &["getrandom::getrandom", "rand_core::RngCore::next_u32"],
    ),
    (
        "tokio",
        &[
            "std::fs::read",
            "std::time::Instant::now",
            "std::process::Command::new",
            "tokio::time::Instant::now",
            "tokio::fs::read",
        ],
    ),
];

fn copy_directory(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create directory");
    for entry in fs::read_dir(from).expect("read directory") {
        let entry = entry.expect("directory entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cargo(arguments: &[&str], directory: &Path) -> std::process::Output {
    Command::new(env!("CARGO"))
        .args(arguments)
        .current_dir(directory)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("CLIPPY_CONF_DIR")
        .output()
        .expect("cargo can be started")
}

/// The triple clippy runs for here: an entry that exists on other triples only
/// (a target tag without it, or a block generated for other triples) has no
/// path to resolve on this one (condition C3: a per-target expectation).
fn host_triple() -> String {
    let output = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("rustc runs");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::to_owned))
        .expect("rustc names its host")
}

/// The `(path, kind, reason, package, version)` of every entry of every block
/// that exists on `host`.
fn block_entries(host: &str) -> Vec<(String, Kind, String, String, String)> {
    let text = fs::read_to_string(repository_root().join("tools/guards/clippy-bans.toml"))
        .expect("the list");
    let list = parse_list(&text).expect("the list parses");
    let mut found = Vec::new();
    for table in &list.tables {
        let Table::Block(block) = table else { continue };
        let generated = block.generated.as_ref().expect("generated");
        if !generated.triples.split(',').any(|triple| triple == host) {
            continue;
        }
        for line in &generated.paths {
            if let Some(tag) = line.split_once(" @").map(|(_, tag)| tag)
                && !tag.split(',').any(|triple| triple == host)
            {
                continue;
            }
            let line = line
                .split_once(" @")
                .map_or(line.as_str(), |(entry, _)| entry);
            let (kind, path) = line.split_once(' ').expect("kind and path");
            let kind = match kind {
                "function" => Kind::Function,
                "method" => Kind::Method,
                "trait-method" => Kind::TraitMethod,
                _ => Kind::Type,
            };
            found.push((
                path.to_owned(),
                kind,
                block.spec.reason.clone(),
                block.spec.package.clone(),
                block.spec.version.clone(),
            ));
        }
    }
    found
}

fn prepare(workspace: &Path, triple: &str, members: &[&str]) {
    fs::copy(
        repository_root().join("Cargo.lock"),
        workspace.join("Cargo.lock"),
    )
    .expect("copy the lock");
    let output = cargo(
        &["metadata", "--offline", "--format-version", "1"],
        workspace,
    );
    assert!(
        output.status.success(),
        "cargo metadata failed on the fixture:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lock = fs::read_to_string(workspace.join("Cargo.lock")).expect("the lock");
    let entries = block_entries(triple);
    for member in members {
        let closure = locked_closure(&lock, member).expect("the member is locked");
        let loaded: BTreeSet<(&str, &str)> = closure
            .iter()
            .map(|(name, version)| (name.as_str(), version.as_str()))
            .collect();
        let mut methods = BTreeMap::new();
        let mut types = BTreeMap::new();
        for (path, kind, reason, package, version) in &entries {
            let reaches = (package == "std" && member.starts_with("tokio"))
                || loaded.contains(&(package.as_str(), version.as_str()));
            if reaches {
                let target = if kind.lint() == Lint::Methods {
                    &mut methods
                } else {
                    &mut types
                };
                target.insert(path.clone(), reason.clone());
            }
        }
        let config = format!(
            "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n{}{}",
            render_array(ARRAY_KEYS.0, &pairs(&methods), &[]),
            render_array(ARRAY_KEYS.1, &pairs(&types), &[])
        );
        fs::write(workspace.join(member).join("clippy.toml"), config).expect("write clippy.toml");
    }
}

fn run_clippy_on(workspace: &Path, target: Option<(&str, &str)>) -> Run {
    let mut arguments = vec![
        "clippy",
        "--offline",
        "--all-targets",
        "--message-format=json",
    ];
    match target {
        Some((triple, package)) => arguments.extend(["--target", triple, "-p", package]),
        None => arguments.push("--workspace"),
    }
    let output = cargo(&arguments, workspace);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "clippy failed on the fixture:\n{stderr}"
    );
    read_clippy_json(&String::from_utf8_lossy(&output.stdout)).expect("clippy output")
}

/// The triples whose `rust-std` the stable toolchain here holds.
fn installed_triples() -> BTreeSet<String> {
    let output = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .expect("rustup lists the targets");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The triples of the matrix whose `rust-std` is not installed: the C7 proof
/// runs clippy for every one of the nine, so a missing one is a failure, not
/// a skipped triple (PS-793; the targets come from `tools/dev/Dockerfile`).
fn missing_matrix_triples(installed: &BTreeSet<String>) -> Vec<&'static str> {
    pigeon_guards::generated::triples::MATRIX
        .iter()
        .copied()
        .filter(|triple| !installed.contains(*triple))
        .collect()
}

fn scratch_workspace(name: &str) -> (Scratch, PathBuf) {
    let scratch = Scratch(std::env::temp_dir().join(format!(
        "td-ps771-generated-clippy-{name}-{}",
        std::process::id()
    )));
    let _ = fs::remove_dir_all(&scratch.0);
    copy_directory(&fixture_root(), &scratch.0);
    let workspace = scratch.0.join("workspace");
    (scratch, workspace)
}

#[test]
fn every_generated_entry_resolves_on_stable_clippy_and_the_planted_uses_fire() {
    let (_scratch, workspace) = scratch_workspace("host");
    let members: Vec<&str> = MEMBERS.iter().map(|(member, _)| *member).collect();
    prepare(&workspace, &host_triple(), &members);
    let run = run_clippy_on(&workspace, None);
    assert!(
        run.config_warnings.is_empty(),
        "an entry does not resolve in a unit that loads its version:\n{:#?}",
        run.config_warnings
    );
    for (member, expected) in MEMBERS {
        for path in expected {
            let fired = run
                .hits
                .iter()
                .filter(|hit| hit.package == member && hit.path == *path)
                .count();
            assert!(
                fired >= 1,
                "{member}: the planted use of `{path}` did not fire (staged blocks must still resolve and fire once applied); hits: {:#?}",
                run.hits
                    .iter()
                    .filter(|hit| hit.package == member)
                    .collect::<Vec<_>>()
            );
        }
    }
}

/// PS-793 r2 (F1): a `returning` block names the associated functions of a
/// type that no public path reaches by their definition path, because the type
/// is still reachable through a public alias or an associated-type projection.
/// The real clippy resolves that path through a private or `pub(crate)` module
/// and fires on both routes.
#[test]
fn the_definition_path_of_a_private_owner_fires_through_an_alias_and_a_projection() {
    let (_scratch, workspace) = scratch_workspace("alias-reach");
    let run = run_clippy_on(&workspace.with_file_name("alias_reach"), None);
    assert!(
        run.config_warnings.is_empty(),
        "a definition path does not resolve through a private module:\n{:#?}",
        run.config_warnings
    );
    let lines_of = |path: &str| -> BTreeSet<usize> {
        run.hits
            .iter()
            .filter(|hit| hit.package == "app" && hit.path == path)
            .map(|hit| hit.line)
            .collect()
    };
    assert_eq!(
        lines_of("dep::imp::Clock::now"),
        BTreeSet::from([6, 11]),
        "the alias and the projection both reach the private clock: {:#?}",
        run.hits
    );
    assert_eq!(lines_of("dep::hidden::Hidden::open"), BTreeSet::from([16]));
}

/// C7: the dev image holds the `rust-std` of all nine triples of the matrix.
#[test]
fn the_toolchain_holds_the_rust_std_of_every_matrix_triple() {
    let missing = missing_matrix_triples(&installed_triples());
    assert!(
        missing.is_empty(),
        "tools/dev/Dockerfile must install the rust-std of every matrix triple; missing: {missing:?}"
    );
}

#[test]
fn a_toolchain_without_one_matrix_triple_is_reported_by_name() {
    let mut installed = installed_triples();
    installed.remove("wasm32-unknown-unknown");
    assert_eq!(
        missing_matrix_triples(&installed),
        ["wasm32-unknown-unknown"]
    );
}

/// C3 and C7: an entry tagged or generated for a triple resolves in clippy
/// run for that triple, for all nine triples of the matrix, so the target tags
/// are proven by the stable compiler and not taken on trust from the nightly
/// JSON.
#[test]
fn the_entries_of_each_matrix_triple_resolve_when_clippy_runs_for_it() {
    let host = host_triple();
    for triple in pigeon_guards::generated::triples::MATRIX
        .iter()
        .filter(|triple| **triple != host)
    {
        // The web triple cannot build tokio with `net`: its member loads the subset that builds there.
        let member = if triple.starts_with("wasm32") {
            "tokioweb"
        } else {
            "tokio"
        };
        let (_scratch, workspace) = scratch_workspace(triple);
        prepare(&workspace, triple, &[member]);
        let run = run_clippy_on(&workspace, Some((triple, &format!("{member}@0.0.0"))));
        assert!(
            run.config_warnings.is_empty(),
            "{triple}: an entry that exists there does not resolve:\n{:#?}",
            run.config_warnings
        );
        let fired = run
            .hits
            .iter()
            .filter(|hit| hit.path == "std::time::Instant::now")
            .count();
        assert!(
            fired >= 1,
            "{triple}: the planted `std::time::Instant::now` did not fire"
        );
    }
}

/// The (path, reason) pairs of a map, the shape `render_array` takes.
fn pairs(map: &BTreeMap<String, String>) -> Vec<(&str, &str)> {
    map.iter()
        .map(|(path, reason)| (path.as_str(), reason.as_str()))
        .collect()
}
