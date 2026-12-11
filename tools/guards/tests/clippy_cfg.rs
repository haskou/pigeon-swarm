// SPDX-License-Identifier: AGPL-3.0-only
//! The clippy-cfg rule over whole workspaces: `fixtures/bad-clippy-cfg` plants every form of the
//! escape (a `#[cfg(not(clippy))]` banned call with a `#[cfg(clippy)]` twin passes
//! `clippy -D warnings` while the product builds the banned call), `fixtures/pass-clippy-cfg`
//! keeps every legitimate mention of clippy. The unit tests of the scanners are in
//! `src/clippycfg/tests.rs`; the real repository is checked by `just guards` and by
//! `the_real_repository_has_no_dependence_on_the_atom` below. The decode half of the rule (what the
//! stable `cargo config get` decodes at a root) has its planted roots in `fixtures/cargo-config`,
//! listed in its `cases.tsv`.

use pigeon_guards::clippycfg::decoded_keys;
use pigeon_guards::{Error, Options, Report, Rule, check_workspace};
use std::ffi::{OsStr, OsString};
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
            // The manifest of the platform crate (manifests are shown relative to the workspace
            // root, sources relative to the member).
            (platform, "crates/platform/Cargo.toml", 11),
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

/// The rows of `fixtures/cargo-config/cases.tsv`: name, root, environment, key.
fn planted_rows(table: &str) -> Vec<[&str; 4]> {
    let rows = table
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty());
    rows.map(|row| {
        let columns: Vec<_> = row.split('\t').collect();
        columns[..]
            .try_into()
            .unwrap_or_else(|_| panic!("a row of cases.tsv has four columns: {row}"))
    })
    .collect()
}

/// A planted root of `fixtures/cargo-config/cases.tsv`: the keys that the stable `cargo config get`
/// decodes there, with the key it must show (`None` for the clean root).
fn planted_decodes() -> Vec<(String, Option<String>, Vec<String>)> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/cargo-config");
    let table = std::fs::read_to_string(folder.join("cases.tsv")).expect("cases.tsv is readable");
    planted_rows(&table)
        .into_iter()
        .map(|[name, root, environment, key]| {
            let variable = environment.replace("@FIXTURES@", &folder.to_string_lossy());
            let variable = variable
                .split_once('=')
                .map(|(name, value)| (name, OsString::from(value)));
            let environment: Vec<(&str, &OsStr)> = variable
                .iter()
                .map(|(name, value)| (*name, value.as_os_str()))
                .collect();
            let keys = decoded_keys(&folder.join(root), &environment)
                .unwrap_or_else(|error| panic!("{name}: the decode could not run: {error}"));
            (name.to_owned(), (key != "-").then(|| key.to_owned()), keys)
        })
        .collect()
}

#[test]
fn every_folder_of_the_planted_cargo_configs_is_named_by_a_row() {
    // Rows to folders is held by the decode (a missing root cannot start); this is the other
    // direction: a planted folder that no row names would be a control that never runs.
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/cargo-config");
    let table = std::fs::read_to_string(folder.join("cases.tsv")).expect("cases.tsv is readable");
    let rows = planted_rows(&table);
    let named = |name: &OsStr| {
        rows.iter().any(|[_, root, environment, _]| {
            name == root.split('/').next().unwrap_or_default()
                || environment.ends_with(&format!("@FIXTURES@/{}", name.to_string_lossy()))
        })
    };
    let entries = std::fs::read_dir(&folder).expect("fixtures/cargo-config is readable");
    let unnamed: Vec<_> = entries
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name != "cases.tsv" && !named(name))
        .collect();
    assert!(unnamed.is_empty(), "folders no row names: {unnamed:?}");
}

#[test]
fn every_planted_cargo_config_decodes_its_key_and_no_value_is_kept() {
    let decodes = planted_decodes();
    // Every case is judged before the verdict, so a broken decode names all of them.
    let missed: Vec<_> = decodes
        .iter()
        .filter_map(|(name, key, keys)| {
            let key = key.as_ref()?;
            let shown = keys.iter().any(|found| found.starts_with(key));
            let leaked = keys.concat().contains("PLANTED_VALUE_MARKER");
            (!shown || leaked).then(|| format!("{name}: `{key}` not in {keys:?}, or a value kept"))
        })
        .collect();
    assert!(missed.is_empty(), "{missed:#?}");
}

#[test]
fn the_clean_planted_root_decodes_to_nothing() {
    let clean: Vec<_> = planted_decodes()
        .into_iter()
        .filter(|(_, key, _)| key.is_none())
        .collect();
    assert_eq!(clean, [("clean".to_owned(), None, Vec::new())]);
}

#[test]
fn the_real_repository_decodes_an_empty_cargo_config() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let keys = decoded_keys(&root, &[])
        .unwrap_or_else(|error| panic!("the decode could not run on the repository: {error}"));
    assert_eq!(keys, Vec::<String>::new());
}

#[test]
fn a_cargo_config_that_cargo_cannot_read_is_an_error_never_a_pass() {
    // Built at test time: a static fixture with invalid TOML would also stop every other reader of
    // the `.cargo` files of the tree.
    let root =
        std::env::temp_dir().join(format!("pigeon-guards-bad-config-{}", std::process::id()));
    std::fs::create_dir_all(root.join(".cargo")).expect("planted root");
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[alias\nPLANTED_VALUE_MARKER",
    )
    .expect("planted config");
    let result = decoded_keys(&root, &[]);
    std::fs::remove_dir_all(&root).expect("planted root removed");
    let error = result.expect_err("an unreadable config is not an empty one");
    assert!(
        matches!(error, Error::CargoConfigFailed { .. }),
        "{error:?}"
    );
    let text = error.to_string();
    assert!(
        text.contains("cargo config get failed") && !text.contains("PLANTED_VALUE_MARKER"),
        "{text}"
    );
}
