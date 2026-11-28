// SPDX-License-Identifier: AGPL-3.0-only
//! The clippy-cfg rule over whole workspaces: `fixtures/bad-clippy-cfg` plants every form of the
//! escape (a `#[cfg(not(clippy))]` banned call with a `#[cfg(clippy)]` twin passes
//! `clippy -D warnings` while the product builds the banned call), `fixtures/pass-clippy-cfg`
//! keeps every legitimate mention of clippy. The unit tests of the scanners are in
//! `src/clippycfg/tests.rs`; the real repository is checked by `just guards` and by
//! `the_real_repository_has_no_dependence_on_the_atom` below.

use pigeon_guards::{Options, Report, Rule, check_workspace};
use std::path::{Path, PathBuf};

fn manifest(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
        .join("Cargo.toml")
}

fn run(fixture: &str) -> Report {
    check_workspace(&manifest(fixture), &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on {fixture}: {error}"))
}

/// `(label, file, line)` of every clippy-cfg violation, sorted.
fn found(report: &Report) -> Vec<(String, String, usize)> {
    let mut found: Vec<(String, String, usize)> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::ClippyCfg)
        .map(|violation| {
            let mut parts = violation.detail.splitn(3, ':');
            let file = parts.next().unwrap_or_default().to_owned();
            let line = parts.next().and_then(|text| text.parse().ok()).unwrap_or(0);
            (violation.crate_name.clone(), file, line)
        })
        .collect();
    found.sort();
    found
}

fn expected(rows: &[(&str, &str, usize)]) -> Vec<(String, String, usize)> {
    let mut rows: Vec<_> = rows
        .iter()
        .map(|(label, file, line)| ((*label).to_owned(), (*file).to_owned(), *line))
        .collect();
    rows.sort();
    rows
}

#[test]
fn every_form_of_the_escape_in_a_fixture_workspace_is_refused() {
    let report = run("bad-clippy-cfg");
    let platform = "pigeon-platform";
    let tooling = "(tooling)";
    let workspace = "(workspace)";
    assert_eq!(
        found(&report),
        expected(&[
            // The escape itself: the banned call under `not(clippy)` and its twin.
            (platform, "src/lib.rs", 7),
            (platform, "src/lib.rs", 10),
            // cfg, cfg_attr (nested), cfg!, spacing, raw identifier, key of a pair, multi-line.
            (platform, "src/forms.rs", 4),
            (platform, "src/forms.rs", 7),
            (platform, "src/forms.rs", 10),
            (platform, "src/forms.rs", 14),
            (platform, "src/forms.rs", 18),
            (platform, "src/forms.rs", 21),
            (platform, "src/forms.rs", 24),
            (platform, "src/forms.rs", 29),
            // The manifest of the platform crate and the cargo config (manifests and config files
            // are shown relative to the workspace root, sources relative to the member).
            (platform, "crates/platform/Cargo.toml", 11),
            (workspace, ".cargo/config.toml", 3),
            // A member's target table on the atom, and its build script that pulls in a second file.
            ("pigeon-proto", "crates/proto/Cargo.toml", 10),
            ("pigeon-proto", "build.rs", 4),
            // Tooling, shown relative to the repository root: the cargo config and a target table
            // on the atom.
            (tooling, "tools/probe/.cargo/config.toml", 3),
            (tooling, "tools/probe/Cargo.toml", 12),
            // The closed list of cargo configs (no line, the file itself): the repository root, a
            // member, a tooling crate with a manifest, the older file name, and a `.cargo` that is
            // a symbolic link.
            (workspace, ".cargo/config.toml", 0),
            (workspace, "crates/platform/.cargo/config.toml", 0),
            (workspace, "tools/probe/.cargo/config.toml", 0),
            (workspace, "tools/legacy/.cargo/config", 0),
            (workspace, "tools/linkcfg/.cargo", 0),
            // Tooling sources: a build script that pulls in a second file, a binary in a directory
            // named `target`, a module in a directory named `fixtures` (exempt only by exact path),
            // a module directory `src/target`, and the crate root itself.
            (tooling, "tools/probe/build.rs", 4),
            (tooling, "tools/probe/src/bin/target/main.rs", 4),
            (tooling, "tools/probe/src/fixtures/mod.rs", 4),
            (tooling, "tools/probe/src/lib.rs", 11),
            (tooling, "tools/probe/src/target/mod.rs", 4),
        ])
    );
}

#[test]
fn routes_into_the_exempt_tree_and_links_that_the_guard_cannot_follow_are_refused() {
    // A path split by `concat!`, an `include!` inside a macro body and a renamed `include!` are
    // refused by the source-scope rule.
    let report = run("bad-clippy-cfg");
    let mut refused: Vec<usize> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::SourceScope)
        .filter_map(|violation| {
            violation
                .detail
                .strip_prefix("tools/probe/src/escape.rs:")
                .and_then(|rest| rest.split(':').next())
                .and_then(|line| line.parse().ok())
        })
        .collect();
    refused.sort_unstable();
    assert_eq!(refused, vec![5, 10, 16]);
    // The two links of the fixture (one into a package, one a `.cargo` folder) are not followed:
    // each is reported under the tooling label whatever it points at.
    let mut links: Vec<&str> = report
        .violations
        .iter()
        .filter(|violation| {
            violation.rule == Rule::SourceScope && violation.crate_name == "(tooling)"
        })
        .map(|violation| violation.detail.as_str())
        .filter(|detail| detail.contains("a tracked symbolic link"))
        .collect();
    links.sort_unstable();
    assert_eq!(
        links,
        [
            "tools/linkcfg/.cargo: a tracked symbolic link (the guard does not follow links)",
            "tools/probe/src/linked: a tracked symbolic link (the guard does not follow links)",
        ]
    );
}

#[test]
fn an_exempt_tree_is_never_scanned_and_a_directory_name_exempts_nothing() {
    let report = run("bad-clippy-cfg");
    let files: Vec<_> = found(&report)
        .into_iter()
        .map(|(_, file, _)| file)
        .collect();
    // The planted package holds `#[cfg(clippy)]` and is not read.
    assert!(
        !files
            .iter()
            .any(|file| file.starts_with("tools/guards/fixtures/")),
        "{files:?}"
    );
    // A `fixtures` directory and a `target` directory below the crate root are read.
    for scanned in [
        "tools/probe/src/fixtures/mod.rs",
        "tools/probe/src/target/mod.rs",
    ] {
        assert!(
            files.iter().any(|file| file == scanned),
            "{scanned}: {files:?}"
        );
    }
}

#[test]
fn legitimate_mentions_of_clippy_pass_everywhere() {
    let report = run("pass-clippy-cfg");
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    // Two member sources, four tooling sources (the build script, the library root and the `fixtures`
    // and `target` modules) and one tooling manifest; the planted package in the exempt tree is not
    // read, and the tree holds no cargo config.
    assert_eq!(report.clippy_cfg_files_checked, 7);
}

#[test]
fn the_message_names_the_atom_and_the_reason() {
    let report = run("bad-clippy-cfg");
    let text = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::ClippyCfg)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "[clippy-cfg] pigeon-platform: src/lib.rs:7:",
        "the cfg atom that only a clippy run sets",
        "a build script is one file",
        "an entry of a `.cargo` directory below the repository root",
        "a symbolic link that cargo would follow",
    ] {
        assert!(text.contains(needle), "{needle}\n{text}");
    }
}

#[test]
fn the_real_repository_has_no_dependence_on_the_atom() {
    // The run asks cargo for the kinds of the locked packages, as `just guards` does.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let report = check_workspace(&root.join("Cargo.toml"), &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on the repository: {error}"));
    let violations: Vec<_> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::ClippyCfg)
        .map(ToString::to_string)
        .collect();
    assert!(violations.is_empty(), "{violations:#?}");
    // Every member file and the tooling tree were read: a pass is never vacuous.
    assert!(
        report.clippy_cfg_files_checked > 100,
        "{}",
        report.clippy_cfg_files_checked
    );
}
