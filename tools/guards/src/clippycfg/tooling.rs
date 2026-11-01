// SPDX-License-Identifier: AGPL-3.0-only
//! The tooling workspaces under `tools/`, and the repository-wide pins of [`super::scripts`].
//!
//! The members of the root workspace are scanned with the rest of their sources
//! ([`crate::scope`]). The tooling crates (`tools/guards`, the keylint workspace,
//! `tools/dev/selftest` and any crate added under `tools/`) are workspaces of their own. Their scope
//! is what cargo says it is, not what a directory walk sees:
//! 1. the walk of `tools/` finds every `Cargo.toml` (and `.cargo/config*` file) outside the
//!    exempt fixture trees, and `cargo metadata --no-deps --offline` of each gives the packages of
//!    its workspace, path dependencies inside the workspace included;
//! 2. each package is scanned like a member ([`crate::scope::scan_sources`] in
//!    [`crate::scope::ScanMode::Tooling`]): every target source path (autodiscovered `src/bin`,
//!    `tests`, `examples`, `benches` and the custom-build script included), every file the
//!    module tree, `#[path]` and `include!` reach, whatever its extension, and every other `.rs`
//!    file under the crate directory. Only the crate-root `target/` is pruned.
//!
//! The one exemption is a closed list of exact fixture trees ([`EXEMPT_FIXTURE_TREES`]): the
//! planted workspaces and overlay trees the guards' own tests feed to the guards, which nothing
//! compiles with clippy. The exemption is never by directory name. It is closed from the inside: a
//! package of a tooling workspace that lies in such a tree, a target source path in one, and a
//! `mod`, `#[path]` or `include!` that reaches one are findings. A new fixture tree needs a row
//! here, and in the real repository a row whose directory is gone fails as stale.
//!
//! A symbolic link in the walk is not followed; one that points at Rust code or a manifest is a
//! finding, because the walk would not see what cargo compiles through it. A link to a tree
//! without either (the studio's Python tools) is ignored. Symbolic links inside a crate directory
//! are findings of the crate scan itself.

use super::{Finding, scripts};
use crate::buildcode;
use crate::error::{Error, FileAction};
use crate::metadata::{self, Member};
use crate::randscan;
use crate::report::{Report, Rule};
use crate::scope::{self, ScanMode, SourceChecks};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Who a finding of the tooling walk is reported under.
const TOOLING_LABEL: &str = "(tooling)";

/// Present in a workspace that holds the guard tool, which is when the build-script pins apply.
const GUARD_MANIFEST: &str = "tools/guards/Cargo.toml";

/// The tooling tree, relative to the workspace root.
const TOOLS_DIRECTORY: &str = "tools";

/// The fixture trees under `tools/` that the scan skips, relative to the workspace root. Each holds
/// planted workspaces or overlay files for the tests of a tool and is compiled by nothing.
pub const EXEMPT_FIXTURE_TREES: &[&str] = &[
    "tools/flows/fixtures",
    "tools/guards/fixtures",
    "tools/guards/keylint/fixtures",
    "tools/guards/src/clippybans/fixtures",
];

/// What the walk of `tools/` found.
#[derive(Default)]
struct Tree {
    manifests: Vec<PathBuf>,
    /// `.cargo/config.toml` and `.cargo/config`: cargo reads cfg expressions from them.
    configs: Vec<PathBuf>,
    symlinks: Vec<PathBuf>,
}

/// Scans the tooling workspaces and checks the build-script pins; returns how many manifests and
/// config files it read (the Rust files are counted by the crate scans).
///
/// # Errors
/// If a directory or file cannot be read, or `cargo metadata` fails for a tooling manifest.
pub(crate) fn check(
    workspace_root: &Path,
    members: &[Member<'_>],
    report: &mut Report,
) -> Result<usize, Error> {
    let root = scope::resolve(workspace_root);
    let tools = root.join(TOOLS_DIRECTORY);
    let exempt: Vec<PathBuf> = EXEMPT_FIXTURE_TREES
        .iter()
        .map(|tree| root.join(tree))
        .filter(|path| path.is_dir())
        .map(|path| scope::resolve(&path))
        .collect();
    let guard_present = root.join(GUARD_MANIFEST).is_file();
    super::cargoconfig::check(&root, &exempt, guard_present, report)?;
    if guard_present {
        stale_gate_rows(&root, report)?;
        for tree in EXEMPT_FIXTURE_TREES {
            if !root.join(tree).is_dir() {
                report.push(
                    Rule::ClippyCfg,
                    TOOLING_LABEL,
                    format!("{tree}: an exempt fixture tree of EXEMPT_FIXTURE_TREES (tools/guards/src/clippycfg/tooling.rs) that no longer exists; remove the row"),
                );
            }
        }
    }
    let mut tree = Tree::default();
    if tools.is_dir() {
        walk(&tools, &exempt, &mut tree)?;
    }
    tree.manifests.sort();
    tree.configs.sort();
    for path in &tree.symlinks {
        report.push(
            Rule::ClippyCfg,
            TOOLING_LABEL,
            format!(
                "{}: symbolic link to Rust code or a manifest in the tooling tree (the clippy-cfg scan does not follow links, so it would not see what cargo compiles through it)",
                shown(&root, path)
            ),
        );
    }
    let mut read = 0;
    for path in tree.manifests.iter().chain(&tree.configs) {
        let text = read_text(path)?;
        read += 1;
        push_all(
            report,
            &shown(&root, path),
            &super::manifest_findings(&text),
        );
    }
    let metadata: Vec<serde_json::Value> = tree
        .manifests
        .iter()
        .map(|manifest| metadata::cargo_metadata(manifest))
        .collect::<Result<_, _>>()?;
    let packages = unique_packages(&metadata)?;
    let tools_root = scope::resolve(&tools);
    let mut scripts_found: BTreeMap<String, String> = BTreeMap::new();
    for member in members {
        record_build_scripts(&root, member, &mut scripts_found)?;
    }
    for member in &packages {
        if exempt.iter().any(|tree| member.directory.starts_with(tree)) {
            scope_violation(report, member, &root);
            continue;
        }
        let checks = SourceChecks {
            mode: ScanMode::Tooling {
                tools_root: &tools_root,
                exempt: &exempt,
            },
            platform_cfg: false,
            security_random: randscan::Policy::product(&[]),
            getrandom_names: &[],
        };
        scope::scan_sources(member, checks, report)?;
        record_build_scripts(&root, member, &mut scripts_found)?;
    }
    if guard_present {
        for problem in scripts::problems(scripts::REVIEWED_BUILD_SCRIPTS, &scripts_found) {
            report.push(Rule::ClippyCfg, TOOLING_LABEL, problem);
        }
    }
    Ok(read)
}

/// Reports a row of the feature-gate allowlist whose file is gone or no longer enables a gate of the row.
fn stale_gate_rows(root: &Path, report: &mut Report) -> Result<(), Error> {
    for (path, gates) in super::ALLOWED_FEATURE_GATES {
        let file = root.join(path);
        let declared = if file.is_file() {
            super::declared_gates(&read_text(&file)?)
        } else {
            Vec::new()
        };
        for gate in *gates {
            if !declared.iter().any(|name| name == gate) {
                report.push(
                    Rule::ClippyCfg,
                    TOOLING_LABEL,
                    format!("{path}: a row of ALLOWED_FEATURE_GATES (tools/guards/src/clippycfg/features.rs) names the gate `{gate}`, which the file no longer enables; remove the row"),
                );
            }
        }
    }
    Ok(())
}

/// The distinct packages over every workspace the metadata describes, by crate directory.
fn unique_packages(metadata: &[serde_json::Value]) -> Result<Vec<Member<'_>>, Error> {
    let mut seen = BTreeSet::new();
    let mut packages = Vec::new();
    for value in metadata {
        for member in metadata::members(value)? {
            if seen.insert(member.directory.clone()) {
                packages.push(member);
            }
        }
    }
    Ok(packages)
}

fn scope_violation(report: &mut Report, member: &Member<'_>, root: &Path) {
    report.push(
        Rule::ClippyCfg,
        member.name,
        format!(
            "{}: a package of a tooling workspace lies in an exempt fixture tree: those trees are not scanned because nothing compiles them, so a compiled package must not live there",
            shown(root, &member.directory)
        ),
    );
}

/// Adds every build script of `member` (its custom-build targets, however the manifest names
/// them) with the digest of its bytes, by workspace-relative path.
fn record_build_scripts(
    root: &Path,
    member: &Member<'_>,
    found: &mut BTreeMap<String, String>,
) -> Result<(), Error> {
    for script in buildcode::build_scripts(member)? {
        let path = scope::resolve(&member.directory.join(script));
        let bytes =
            std::fs::read(&path).map_err(|source| Error::io(FileAction::Read, &path, source))?;
        found.insert(shown(root, &path), scripts::hex_digest(&bytes));
    }
    Ok(())
}

fn push_all(report: &mut Report, file: &str, findings: &[Finding]) {
    for finding in findings {
        report.push(
            Rule::ClippyCfg,
            TOOLING_LABEL,
            format!("{file}:{}: {}", finding.line, finding.detail),
        );
    }
}

fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::io(FileAction::Read, path, source))
}

/// Collects the manifests, cargo config files and risky symbolic links under `directory`, outside
/// the exempt trees. A `target` directory is skipped only at a crate root (next to a manifest).
fn walk(directory: &Path, exempt: &[PathBuf], tree: &mut Tree) -> Result<(), Error> {
    let at_crate_root = directory.join("Cargo.toml").is_file();
    let entries = std::fs::read_dir(directory)
        .map_err(|source| Error::io(FileAction::List, directory, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::io(FileAction::List, directory, source))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry
            .file_type()
            .map_err(|source| Error::io(FileAction::Inspect, &path, source))?;
        if file_type.is_symlink() {
            if holds_rust(&path, 0) {
                tree.symlinks.push(path);
            }
        } else if file_type.is_dir() {
            let skip =
                (name == "target" && at_crate_root) || exempt.contains(&scope::resolve(&path));
            if !skip {
                walk(&path, exempt, tree)?;
            }
        } else if name == "Cargo.toml" {
            tree.manifests.push(path);
        } else if matches!(name.as_str(), "config" | "config.toml")
            && directory
                .file_name()
                .is_some_and(|parent| parent == ".cargo")
        {
            tree.configs.push(path);
        }
    }
    Ok(())
}

/// True when `path`, which is a symbolic link, resolves to a Rust file, a manifest, or a directory
/// that holds one (a link below it counts, and so does a tree deeper than the walk reads).
fn holds_rust(path: &Path, depth: usize) -> bool {
    const MAX_DEPTH: usize = 12;
    let Ok(metadata) = std::fs::metadata(path) else {
        // A dangling link leads nowhere cargo can compile.
        return false;
    };
    if metadata.is_file() {
        return path.extension().is_some_and(|extension| extension == "rs")
            || path.file_name().is_some_and(|name| name == "Cargo.toml");
    }
    if depth >= MAX_DEPTH {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return true;
    };
    entries.flatten().any(|entry| {
        let nested = entry.path();
        let is_link = entry.file_type().is_ok_and(|kind| kind.is_symlink());
        holds_rust(&nested, depth + 1) || (is_link && nested.is_dir())
    })
}
