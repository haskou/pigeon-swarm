// SPDX-License-Identifier: AGPL-3.0-only
//! The lints of the root `Cargo.toml` fire where they must and stay quiet in test code, and the
//! two ban-list lints cannot be silenced. A lint that is configured but never fires forbids
//! nothing, so these tests run `cargo clippy` on probe crates that use the real
//! `[workspace.lints]` tables:
//! - readability lints, with the real root `clippy.toml`: `unwrap`, `expect` and an undocumented
//!   public item outside tests are each reported once, `unwrap` and `expect` inside `#[cfg(test)]`
//!   are not;
//! - ban lists, with a `clippy.toml` of their own: a plain use is reported, in test code too, and
//!   each form of `allow`, `expect` and `warn` of `clippy::disallowed_methods` or
//!   `clippy::disallowed_types` is refused by `rustc` (E0453, cases c0 to c12 of
//!   `fixtures/forbid-ban-lists`);
//! - negative control: the same `allow` is accepted when the two `forbid` lines are taken out;
//! - manifests: the root table forbids both lints, and every member either inherits it or repeats
//!   both lines in a lints table of its own.

use std::fs;
use std::path::{Path, PathBuf};

#[path = "support/clippy_cargo.rs"]
mod clippy_cargo;
use clippy_cargo::cargo_command;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn root_manifest() -> String {
    fs::read_to_string(repository_root().join("Cargo.toml")).expect("root manifest")
}

/// The `[workspace.lints.*]` tables of the root manifest, verbatim, with the
/// three lints this test is about checked to be present first.
fn workspace_lint_tables() -> String {
    let manifest = root_manifest();
    let start = manifest
        .find("[workspace.lints.rust]")
        .expect("root manifest has [workspace.lints.rust]");
    let tables = manifest[start..].to_owned();
    for expected in [
        "missing_docs = \"deny\"",
        "unwrap_used = \"deny\"",
        "expect_used = \"deny\"",
    ] {
        assert!(tables.contains(expected), "root lints lack `{expected}`");
    }
    tables
}

const PROBE: &str = r#"//! Probe crate.

/// Documented, but panics on the production path.
pub fn production_unwrap() -> u8 {
    Some(1_u8).unwrap()
}

/// Documented, but panics on the production path.
pub fn production_expect() -> u8 {
    Some(1_u8).expect("always some")
}

pub fn undocumented() {}

#[cfg(test)]
mod tests {
    #[test]
    fn unwrap_and_expect_are_allowed_in_tests() {
        assert_eq!(Some(1_u8).unwrap(), 1);
        assert_eq!(Some(1_u8).expect("some"), 1);
    }
}
"#;

/// A probe crate in a folder of its own that inherits the lint `tables` given and is read by the
/// `clippy.toml` given.
fn new_probe(label: &str, tables: &str, clippy_toml: &str) -> PathBuf {
    let probe = std::env::temp_dir().join(format!("td-ws-lints-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&probe);
    fs::create_dir_all(probe.join("src")).expect("create probe");
    fs::write(
        probe.join("Cargo.toml"),
        format!(
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lints]\nworkspace = true\n\n[workspace]\n\n{tables}"
        ),
    )
    .expect("write manifest");
    fs::write(probe.join("clippy.toml"), clippy_toml).expect("write clippy.toml");
    probe
}

/// `cargo clippy --all-targets` on the probe, for the `target` given or the host: whether it
/// succeeded, and what it printed on stderr.
fn run_clippy(probe: &Path, target: Option<&str>) -> (bool, String) {
    let mut command = cargo_command();
    command
        .args(["clippy", "--all-targets", "--offline", "--manifest-path"])
        .arg(probe.join("Cargo.toml"));
    if let Some(target) = target {
        command.args(["--target", target]);
    }
    let output = command
        // Pedantic noise (`must_use_candidate`, ...) is not what is tested.
        .args(["--", "-A", "clippy::pedantic"])
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_TARGET_DIR", probe.join("target"))
        .output()
        .expect("cargo clippy can be started");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_workspace_lints_fire_outside_tests_and_not_inside() {
    let root_clippy =
        fs::read_to_string(repository_root().join("clippy.toml")).expect("root clippy.toml");
    let probe = new_probe("readability", &workspace_lint_tables(), &root_clippy);
    fs::write(probe.join("src/lib.rs"), PROBE).expect("write probe source");
    let (success, stderr) = run_clippy(&probe, None);
    let _ = fs::remove_dir_all(&probe);

    assert!(!success, "the probe compiled clean:\n{stderr}");
    assert_eq!(
        stderr.matches("error: used `unwrap()`").count(),
        1,
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("error: used `expect()`").count(),
        1,
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("error: missing documentation").count(),
        1,
        "{stderr}"
    );
}

/// The two lints of every `clippy.toml` ban list.
const BAN_LISTS: [&str; 2] = ["disallowed_methods", "disallowed_types"];

/// The lines of the table `header`, trimmed, up to the next table header.
fn table_lines<'a>(manifest: &'a str, header: &str) -> Vec<&'a str> {
    manifest
        .lines()
        .skip_while(|line| line.trim() != header)
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .map(str::trim)
        .collect()
}

/// Whether the lines set both ban-list lints to `forbid`.
fn forbids_both(lines: &[&str]) -> bool {
    BAN_LISTS
        .iter()
        .all(|lint| lines.contains(&format!("{lint} = \"forbid\"").as_str()))
}

/// `Ok` when the member manifest inherits the workspace lints or repeats both `forbid` lines in a
/// `[lints.clippy]` table of its own.
fn ban_lists_forbidden(manifest: &str) -> Result<(), &'static str> {
    if table_lines(manifest, "[lints]").contains(&"workspace = true")
        || forbids_both(&table_lines(manifest, "[lints.clippy]"))
    {
        return Ok(());
    }
    Err(
        "neither inherits `[lints] workspace = true` nor forbids both ban-list lints in `[lints.clippy]`",
    )
}

#[test]
fn the_root_manifest_forbids_both_ban_list_lints() {
    let manifest = root_manifest();
    assert!(
        forbids_both(&table_lines(&manifest, "[workspace.lints.clippy]")),
        "`[workspace.lints.clippy]` of the root manifest must set {BAN_LISTS:?} to \"forbid\""
    );
}

#[test]
fn every_member_inherits_the_workspace_lints_or_forbids_both_ban_list_lints() {
    let mut checked = 0_usize;
    let mut problems = Vec::new();
    for folder in ["crates", "apps"] {
        let entries = fs::read_dir(repository_root().join(folder)).expect("member folder");
        for entry in entries {
            let manifest_path = entry.expect("folder entry").path().join("Cargo.toml");
            if !manifest_path.is_file() {
                continue;
            }
            let manifest = fs::read_to_string(&manifest_path)
                .unwrap_or_else(|why| panic!("{}: {why}", manifest_path.display()));
            checked += 1;
            if let Err(why) = ban_lists_forbidden(&manifest) {
                problems.push(format!("{}: {why}", manifest_path.display()));
            }
        }
    }
    assert!(checked > 0, "no member manifest was read");
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_member_without_the_inherit_and_without_both_forbid_lines_is_red() {
    const HEAD: &str = "[package]\nname = \"m\"\nversion = \"0.0.0\"\n\n";
    let red = [
        ("no lints table", String::new()),
        (
            "a table of its own without the lines",
            "[lints.clippy]\nunwrap_used = \"deny\"\n".to_owned(),
        ),
        (
            "one of the two lines",
            "[lints.clippy]\ndisallowed_methods = \"forbid\"\n".to_owned(),
        ),
        (
            "both lines at `deny`",
            "[lints.clippy]\ndisallowed_methods = \"deny\"\ndisallowed_types = \"deny\"\n"
                .to_owned(),
        ),
        (
            "the inherit under another table",
            "[lints.rust]\nworkspace = true\n".to_owned(),
        ),
    ];
    for (what, tail) in red {
        assert!(
            ban_lists_forbidden(&format!("{HEAD}{tail}")).is_err(),
            "a member with {what} passed"
        );
    }
    let green = [
        ("the inherit", "[lints]\nworkspace = true\n"),
        (
            "both lines in a table of its own",
            "[lints.clippy]\ndisallowed_methods = \"forbid\"\ndisallowed_types = \"forbid\"\n",
        ),
    ];
    for (what, tail) in green {
        assert!(
            ban_lists_forbidden(&format!("{HEAD}{tail}")).is_ok(),
            "a member with {what} failed"
        );
    }
}

/// The `clippy.toml` of the ban-list probes: one banned method and one banned type.
const BAN_LIST_CLIPPY_TOML: &str = r#"disallowed-methods = [{ path = "std::process::id", reason = "fixture ban" }]
disallowed-types = [{ path = "std::collections::HashSet", reason = "fixture ban" }]
"#;

/// What a case of `fixtures/forbid-ban-lists` must show.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The ban is reported and the compiler refuses nothing.
    Fires,
    /// The compiler refuses the suppression (E0453) and no ban is reported.
    Refused,
}

/// The target of the row of `just clippy` that compiles for Windows.
const WINDOWS: &str = "x86_64-pc-windows-msvc";

/// The cases, c0 to c12, with the target each runs for (`None`: the host). Case c12 runs twice: where `windows` is false its
/// `allow` is no attribute and the bans fire, and where it is true the compiler refuses it.
const CASES: [(&str, Outcome, Option<&str>); 14] = [
    ("c0_plain_use", Outcome::Fires, None),
    ("c1_allow_warnings", Outcome::Fires, None),
    ("c2_allow", Outcome::Refused, None),
    ("c3_expect", Outcome::Refused, None),
    ("c4_warn", Outcome::Refused, None),
    ("c5_allow_style_group", Outcome::Refused, None),
    ("c6_allow_all_group", Outcome::Refused, None),
    ("c7_crate_level_allow", Outcome::Refused, None),
    ("c8_cfg_attr_allow", Outcome::Refused, None),
    ("c9_macro_built_allow", Outcome::Refused, None),
    ("c10_old_lint_names", Outcome::Refused, None),
    ("c11_allow_in_a_test_module", Outcome::Refused, None),
    ("c12_cfg_attr_windows_allow", Outcome::Fires, None),
    (
        "c12_cfg_attr_windows_allow",
        Outcome::Refused,
        Some(WINDOWS),
    ),
];

fn case_source(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/forbid-ban-lists")
        .join(format!("{name}.rs"));
    fs::read_to_string(&path).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
}

/// Runs one case in `probe` and says what is wrong with its result, if anything.
fn judge(probe: &Path, name: &str, outcome: Outcome, target: Option<&str>) -> Option<String> {
    fs::write(probe.join("src/lib.rs"), case_source(name)).expect("write case source");
    let (success, stderr) = run_clippy(probe, target);
    let refused = stderr.contains("E0453");
    let reported_method = stderr.contains("use of a disallowed method");
    let reported_type = stderr.contains("use of a disallowed type");
    let reported = reported_method || reported_type;
    let wrong = match outcome {
        Outcome::Fires => success || refused || !(reported_method && reported_type),
        Outcome::Refused => success || !refused || reported,
    };
    wrong.then(|| {
        format!("{name} ({target:?}): success {success}, refused {refused}, reported {reported}:\n{stderr}")
    })
}

#[test]
fn every_case_file_is_listed_and_every_listed_case_has_a_file() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/forbid-ban-lists");
    let mut on_disk: Vec<String> = fs::read_dir(&folder)
        .expect("case folder")
        .map(|entry| entry.expect("case entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .map(|path| {
            path.file_stem()
                .expect("case stem")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = CASES.iter().map(|&(name, ..)| name.to_owned()).collect();
    listed.sort();
    listed.dedup();
    assert_eq!(on_disk, listed, "CASES and {} differ", folder.display());
}

#[test]
fn no_form_of_suppression_silences_the_two_ban_lists() {
    let probe = new_probe("forbid", &workspace_lint_tables(), BAN_LIST_CLIPPY_TOML);
    let wrong: Vec<String> = CASES
        .iter()
        .filter_map(|&(name, outcome, target)| judge(&probe, name, outcome, target))
        .collect();
    let _ = fs::remove_dir_all(&probe);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn without_the_two_forbid_lines_an_allow_silences_the_ban_lists() {
    let mut tables = workspace_lint_tables();
    for lint in BAN_LISTS {
        let line = format!("{lint} = \"forbid\"\n");
        assert!(tables.contains(&line), "root lints lack `{line}`");
        tables = tables.replace(&line, "");
    }
    let probe = new_probe("control", &tables, BAN_LIST_CLIPPY_TOML);
    fs::write(probe.join("src/lib.rs"), case_source("c2_allow")).expect("write case source");
    let (success, stderr) = run_clippy(&probe, None);
    let _ = fs::remove_dir_all(&probe);
    assert!(
        success,
        "the allow was refused without the forbid lines:\n{stderr}"
    );
    assert!(!stderr.contains("use of a disallowed"), "{stderr}");
}
