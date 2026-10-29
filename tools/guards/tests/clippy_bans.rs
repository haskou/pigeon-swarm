// SPDX-License-Identifier: AGPL-3.0-only
//! The shared clippy ban list `tools/guards/clippy-bans.toml` (PS-748) against
//! the real clippy, because a path that names nothing forbids nothing and says
//! so only in a warning that `-D warnings` does not turn into a failure.
//!
//! - `the_fixture_reports_every_entry_exactly_once`: clippy runs on
//!   `fixtures/clippy-bans/workspace`, whose `clippy.toml` is rendered from the
//!   whole list. The list, `planted.txt` and the clippy hits must be the same
//!   set, and each entry must be reported exactly once. The build script of
//!   `build-script` and the never-spelled targets of `never-spelled` are
//!   checked on their own.
//! - `an_alias_entry_warns_and_a_rename_key_entry_says_nothing`: the two ways
//!   an entry silently forbids nothing, shown on the real clippy, which is why
//!   the list refuses both (`clippybans::parse_list`).
//! - `the_real_workspace_has_no_unexpected_configuration_warning`: clippy on the
//!   repository; every "does not refer to a reachable ..." warning must be a
//!   `[[unreachable]]` row of the list.
//! - `the_repository_satisfies_the_clippy_ban_rule`: `Rule::ClippyBans` on the
//!   repository (member files, pin table, list against `Cargo.lock`).
//!
//! Mutation controls (producer-run): one `[[ban]]` removed from the list fails
//! the first test (list, `planted.txt` and hits differ); a bumped row of
//! `REVIEWED_PINS` fails the last; an alias or a rename-key entry added to the
//! list fails the first (alias: no hit) or the parser (rename key).

use pigeon_guards::clippybans::{
    ARRAY_KEYS, BanList, Lint, Run, coverage_problems, entries_reaching, locked_closure,
    parse_list, read_clippy_json, render_array, stale_rows, unexpected_warnings,
};
use pigeon_guards::{Options, Rule, check_workspace};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `cargo` this file starts. `CLIPPY_CONF_DIR` is removed: set by a
/// nextest setup script or `NEXTEST_ENV` it would point clippy at another
/// configuration file, and the oracle would judge that file instead of the
/// member's own (the build-file scan of `Rule::ClippyBans` is the second line).
fn cargo_command(arguments: &[&str], directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO"));
    command
        .args(arguments)
        .current_dir(directory)
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("CLIPPY_CONF_DIR");
    command
}

#[test]
fn every_cargo_command_of_the_oracle_drops_clippy_conf_dir() {
    let command = cargo_command(&["clippy"], &repository_root());
    let dropped = command
        .get_envs()
        .any(|(name, value)| name == "CLIPPY_CONF_DIR" && value.is_none());
    assert!(
        dropped,
        "CLIPPY_CONF_DIR must be removed from the child environment"
    );
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/clippy-bans")
}

fn real_list() -> BanList {
    let text = fs::read_to_string(repository_root().join("tools/guards/clippy-bans.toml"))
        .expect("the ban list is readable");
    parse_list(&text).expect("the ban list parses")
}

/// A scratch copy of the fixture, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("td-ps748-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        copy_directory(&fixture_root(), &root);
        Self(root)
    }

    fn workspace(&self) -> PathBuf {
        self.0.join("workspace")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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

/// The members of the fixture workspace.
const MEMBERS: [&str; 3] = ["bans", "build-script", "never-spelled"];

/// Writes the repository lock, lets cargo add the fixture packages to it (the
/// versions stay the reviewed ones), and writes one `clippy.toml` per member
/// holding the list entries that reach that member's closure, the way
/// `Rule::ClippyBans` expects a real member to look. `extra_methods` and `extra_types` are added
/// below the marker of `never-spelled`.
fn prepare(
    workspace: &Path,
    list: &BanList,
    extra_methods: &[(&str, &str)],
    extra_types: &[(&str, &str)],
) {
    fs::copy(
        repository_root().join("Cargo.lock"),
        workspace.join("Cargo.lock"),
    )
    .expect("copy the repository lock");
    let output = cargo_command(
        &["metadata", "--offline", "--format-version", "1"],
        workspace,
    )
    .output()
    .expect("cargo metadata can be started");
    assert!(
        output.status.success(),
        "cargo metadata failed on the fixture:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lock = fs::read_to_string(workspace.join("Cargo.lock")).expect("the lock");
    for member in MEMBERS {
        let closure = locked_closure(&lock, member).expect("the member is in the lock");
        let pairs: Vec<(&str, &str)> = closure
            .iter()
            .map(|(name, version)| (name.as_str(), version.as_str()))
            .collect();
        let reaching = entries_reaching(list, &pairs);
        if member == "bans" {
            assert_eq!(
                reaching.len(),
                list.bans.len(),
                "every entry of the list must reach the member that plants them"
            );
        }
        let of_lint = |lint: Lint| -> Vec<(&str, &str)> {
            reaching
                .iter()
                .filter(|ban| ban.kind.lint() == lint)
                .map(|ban| (ban.path.as_str(), ban.reason.as_str()))
                .collect()
        };
        let own = |extras: &[(&str, &str)]| -> Vec<(String, String)> {
            if member == "never-spelled" {
                extras
                    .iter()
                    .map(|(path, reason)| ((*path).to_owned(), (*reason).to_owned()))
                    .collect()
            } else {
                Vec::new()
            }
        };
        let config = format!(
            "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n{}{}",
            render_array(ARRAY_KEYS.0, &of_lint(Lint::Methods), &own(extra_methods)),
            render_array(ARRAY_KEYS.1, &of_lint(Lint::Types), &own(extra_types))
        );
        fs::write(workspace.join(member).join("clippy.toml"), config).expect("write clippy.toml");
    }
}

/// Runs `cargo clippy` in the prepared workspace with `arguments`.
fn run_clippy(workspace: &Path, arguments: &[&str]) -> (bool, Run, String) {
    let output = cargo_command(
        &[&["clippy", "--offline", "--message-format=json"], arguments].concat(),
        workspace,
    )
    .output()
    .expect("cargo clippy can be started");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let run = read_clippy_json(&stdout).unwrap_or_else(|problem| {
        panic!(
            "clippy output: line {}: {}\n{stderr}",
            problem.line, problem.reason
        )
    });
    (output.status.success(), run, stderr)
}

fn planted() -> BTreeSet<String> {
    let text = fs::read_to_string(fixture_root().join("planted.txt")).expect("planted.txt");
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_fixture_reports_every_entry_exactly_once() {
    let list = real_list();
    let entries: BTreeSet<String> = list.bans.iter().map(|ban| ban.path.clone()).collect();
    let planted = planted();
    assert_eq!(
        entries, planted,
        "the list and fixtures/clippy-bans/planted.txt differ: an entry needs a planted use in workspace/bans, and a planted use needs its entry"
    );
    let scratch = Scratch::new("fixture");
    prepare(&scratch.workspace(), &list, &[], &[]);
    let (success, run, stderr) =
        run_clippy(&scratch.workspace(), &["--workspace", "--all-targets"]);
    assert!(success, "clippy failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "an entry is unusable: {:?}",
        run.config_warnings
    );
    let problems = coverage_problems(planted.iter().map(String::as_str), &run.hits, |hit| {
        hit.package == "bans"
    });
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A planted path whose entry is not in the list is reported as a hit that is
    // no entry; an entry without a planted use is reported as missing.
    let missing = coverage_problems(
        planted
            .iter()
            .map(String::as_str)
            .chain(["argon2::Argon2::no_such_function"]),
        &run.hits,
        |hit| hit.package == "bans",
    );
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].contains("no_such_function") && missing[0].contains("was not reported"));
    assert_build_script_is_linted(&run);
    assert_never_spelled_targets(&run);
}

/// Clippy lints a build script like any other target of a member.
fn assert_build_script_is_linted(run: &Run) {
    let hits: Vec<_> = run
        .hits
        .iter()
        .filter(|hit| hit.package == "build-script")
        .collect();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].path, "argon2::ParamsBuilder");
    assert_eq!(hits[0].unit, "custom-build:build-script-build");
    assert!(hits[0].file.ends_with("build.rs"), "{hits:?}");
}

/// Spike G1 rows T04c, T20c, T26: the type entry is silent when the type is
/// inferred or hidden behind a dependency alias, the method entry fires; a Cargo
/// rename key still resolves to the item of the package-named entry.
fn assert_never_spelled_targets(run: &Run) {
    let mut paths: Vec<&str> = run
        .hits
        .iter()
        .filter(|hit| hit.package == "never-spelled")
        .map(|hit| hit.path.as_str())
        .collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        ["argon2::Argon2::hash_password_into", "argon2::Params"],
        "never-spelled: the method entry fires once on an inferred target, the type entry `argon2::Argon2` never fires on a type that is not written, `argon2::Params` fires once through the rename key"
    );
}

#[test]
fn an_alias_entry_warns_and_a_rename_key_entry_says_nothing() {
    let list = real_list();
    let scratch = Scratch::new("silent");
    // No list entry for `never-spelled`, so the crate has no hit of its own and
    // `-D warnings` can only fail on the configuration warning under test.
    let nothing = BanList::default();
    let arguments = ["--package", "never-spelled", "--", "-D", "warnings"];

    // `producer::Hasher` is a type alias (like `hkdf::Hkdf`): a path through it
    // does not resolve. The run exits 0
    // under `-D warnings`, so the warning must be read.
    prepare(
        &scratch.workspace(),
        &nothing,
        &[(
            "producer::Hasher::hash_password_into",
            "a path through a type alias names nothing",
        )],
        &[],
    );
    let (success, run, stderr) = run_clippy(&scratch.workspace(), &arguments);
    assert!(
        success,
        "a configuration warning does not fail -D warnings, but clippy did:\n{stderr}"
    );
    let warned: Vec<_> = run
        .config_warnings
        .iter()
        .filter(|warning| warning.path.as_deref() == Some("producer::Hasher::hash_password_into"))
        .collect();
    assert!(
        !warned.is_empty(),
        "no warning for the alias entry: {:?}",
        run.config_warnings
    );
    assert!(
        warned.iter().all(|warning| warning.is_unreachable_path()),
        "{warned:?}"
    );
    assert!(
        !unexpected_warnings(&run.config_warnings, &list.unreachable).is_empty(),
        "the alias warning must fail the check when no row excuses it"
    );

    // A Cargo rename key: no hit and no warning, the entry forbids nothing,
    // although the crate uses `renamed::Params`.
    prepare(
        &scratch.workspace(),
        &nothing,
        &[],
        &[("renamed::Params", "a rename key names nothing")],
    );
    let (success, run, stderr) = run_clippy(&scratch.workspace(), &arguments);
    assert!(success, "{stderr}");
    assert!(
        run.hits.is_empty(),
        "a rename key reached an item: {:?}",
        run.hits
    );
    assert!(
        run.config_warnings.is_empty(),
        "clippy warned about a rename key (then the list needs no special refusal): {:?}",
        run.config_warnings
    );
}

#[test]
fn the_real_workspace_has_no_unexpected_configuration_warning() {
    let list = real_list();
    let output = cargo_command(
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--message-format=json",
        ],
        &repository_root(),
    )
    .output()
    .expect("cargo clippy can be started");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "clippy failed on the repository:\n{stderr}"
    );
    let run = read_clippy_json(&String::from_utf8_lossy(&output.stdout)).expect("clippy output");
    let unexpected = unexpected_warnings(&run.config_warnings, &list.unreachable);
    assert!(
        unexpected.is_empty(),
        "unexpected clippy.toml warnings:\n{}",
        unexpected.join("\n")
    );
    let stale = stale_rows(&run.config_warnings, &list.unreachable);
    assert!(stale.is_empty(), "{}", stale.join("\n"));
}

#[test]
fn the_repository_satisfies_the_clippy_ban_rule() {
    let report = check_workspace(
        &repository_root().join("Cargo.toml"),
        &Options {
            require_all_members: true,
            ..Options::default()
        },
    )
    .expect("the guards run on the repository");
    let broken: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::ClippyBans)
        .map(ToString::to_string)
        .collect();
    assert!(broken.is_empty(), "{}", broken.join("\n"));
    assert_eq!(
        report.clippy_configs_checked,
        report.members.len() + 1,
        "the root file and one file per member are compared"
    );
}
