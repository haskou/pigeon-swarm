// SPDX-License-Identifier: AGPL-3.0-only
//! Negative controls of the lint gates of the root `Cargo.toml` (`code-style.md`, the
//! bullets "One level of abstraction per function" and "Device and grant states").
//!
//! The gates are standard clippy lints at level `deny` in `[workspace.lints.clippy]`. A lint that
//! is configured but never fires forbids nothing, so this test builds the sources of
//! `tools/guards/fixtures/lint-gates/src/` as a probe crate in `temp_dir` (never in the tree: a
//! `Cargo.lock` or `target/` there would break the tree hash) with the live lint tables of the root
//! manifest copied in at test time, and runs `cargo clippy --message-format=json` without
//! `-D warnings`, so the level of every report comes from the configuration:
//!
//! - one file per gated lint is reported by that lint once, at level error, and by nothing else;
//! - `at_limit.rs` sits on every limit (7 arguments, 100 counted lines, complexity 25, an
//!   exhaustive match) and reports nothing;
//! - with one entry removed from the copied table, the file of that lint no longer reports it at
//!   level error (silent, or a warning of the `pedantic` group), so the entry of the live table is
//!   what makes it fire;
//! - `wildcard_enum_match_arm` is no table entry: its fixture carries the inner `deny` line that the
//!   state-table modules carry, and fires once;
//! - the file set equals the set of gated entries, both directions, and `crates/win32/Cargo.toml`
//!   carries each gated entry at the same level;
//! - no `clippy.toml` sets a threshold: clippy reads the nearest file only, so a key in the root
//!   file would never reach the members.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The entries of `[workspace.lints.clippy]` that are gates of this test, each with a fixture file
/// and the level at which its lint still reports once the entry is gone: `pedantic` is at `warn`
/// and holds the first two, `cognitive_complexity` is in no default group and falls silent.
const GATED: [(&str, Option<&str>); 3] = [
    ("too_many_arguments", Some("warning")),
    ("too_many_lines", Some("warning")),
    ("cognitive_complexity", None),
];

/// The other entries of `[workspace.lints.clippy]`: not gates of this test (the first has its
/// own test, `workspace_lints.rs`). A new entry must be listed here or get a fixture.
const OTHER_ENTRIES: [&str; 3] = ["pedantic", "unwrap_used", "expect_used"];

/// The fixture of the module-level gate of the state and verdict modules. It is no table entry:
/// the `deny` sits in the module (the line of the module file), so the fixture carries it.
const MODULE_LEVEL: &str = "wildcard_enum_match_arm";

/// The files that carry the module-level `deny` of the state-table modules, exactly (spec 3.2.1). A
/// `deny` covers the module file and every module declared under it, so a parent stands for its
/// children. A new state-table module is added here in the same change.
/// `the_state_table_modules_carry_the_deny_line_exactly` fails on a deleted line, on a line that is
/// not live (see [`deny_lines`]), on a file outside this list that carries the line, and on a listed
/// file that was moved or renamed. It does not see a `match` on a state or verdict enum that moves to
/// a module outside this list: review holds that (`code-style.md`, "Device and grant states"). Error
/// enums are not states: a catch-all over one inside these modules takes a reasoned `#[expect]` on
/// its function.
const STATE_TABLE_MODULES: [&str; 30] = [
    "crates/cli/src/commands/revoke_device/handoff.rs",
    "crates/core/src/contacts/trust.rs",
    "crates/core/src/grants/gate.rs",
    "crates/core/src/held_record.rs",
    "crates/core/src/inbox/route.rs",
    "crates/core/src/own_list.rs",
    "crates/core/src/own_list/adoption.rs",
    "crates/core/src/own_list/standing.rs",
    "crates/core/src/rotation/rounds.rs",
    "crates/crypto/src/identity_records/device_join.rs",
    "crates/crypto/src/identity_records/device_list.rs",
    "crates/new-device/src/machine.rs",
    "crates/proto/src/identity_records/device_fields.rs",
    "crates/proto/src/identity_records/layout.rs",
    "crates/sdk/src/contacts/record/revoked.rs",
    "crates/sdk/src/linking/new_device_side/new_device.rs",
    "crates/sdk/src/linking/new_device_side/new_device/ports/outcome.rs",
    "crates/sdk/src/new_device_draft.rs",
    "crates/sdk/src/own_devices.rs",
    "crates/sdk/src/own_list/mod.rs",
    "crates/sdk/src/profile/devices/grants.rs",
    "crates/sdk/src/profile/devices/own_observation.rs",
    "crates/sdk/src/profile/devices/own_records.rs",
    "crates/sdk/src/profile/devices/own_standing.rs",
    "crates/sdk/src/profile/devices/rotation_schedule.rs",
    "crates/sdk/src/profile/linking_route.rs",
    "crates/sdk/src/profile/pending_publication.rs",
    "crates/sdk/src/profile/prekeys.rs",
    "crates/sdk/src/recovery.rs",
    "crates/store/src/device_state.rs",
];

/// The line, at column 0, that makes a module refuse a catch-all arm.
const DENY_LINE: &str = "#![deny(clippy::wildcard_enum_match_arm)]";

/// The codes under which the compiler and clippy report a lint name they do not know.
const UNKNOWN_LINT_CODES: [&str; 3] = ["E0602", "unknown_lints", "clippy::unknown_clippy_lints"];

/// The fixture that sits on every limit.
const AT_LIMIT: &str = "at_limit";

/// The threshold keys of the three lints in a `clippy.toml`.
const THRESHOLD_KEYS: [&str; 3] = [
    "too-many-arguments-threshold",
    "too-many-lines-threshold",
    "cognitive-complexity-threshold",
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture_sources() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/lint-gates/src")
}

/// Every `cargo` this file starts. `CLIPPY_CONF_DIR` is removed: set by a setup script or the
/// caller's shell it would point clippy at another configuration file (ADR 0004 section 8).
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
}

#[test]
fn every_cargo_command_of_the_probe_drops_clippy_conf_dir() {
    let dropped = cargo_command()
        .get_envs()
        .any(|(name, value)| name == "CLIPPY_CONF_DIR" && value.is_none());
    assert!(
        dropped,
        "CLIPPY_CONF_DIR must be removed from the child environment"
    );
}

/// The text of the tables of `manifest` whose header starts with `prefix`, up to the first table
/// that does not.
fn tables_with_prefix(manifest: &str, prefix: &str) -> String {
    let mut tables = String::new();
    let mut inside = false;
    for line in manifest.lines() {
        if line.starts_with('[') {
            inside = line.starts_with(prefix);
        }
        if inside {
            tables.push_str(line);
            tables.push('\n');
        }
    }
    tables
}

fn read(path: &str) -> String {
    fs::read_to_string(repository_root().join(path))
        .unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The `[workspace.lints.*]` tables of the root manifest, as the `[workspace.lints.*]` tables of a
/// probe workspace.
fn live_workspace_lints() -> String {
    tables_with_prefix(&read("Cargo.toml"), "[workspace.lints.")
}

/// The lint entries of the table `[<header>]` in `text` as `(name, value)`.
fn entries(text: &str, header: &str) -> Vec<(String, String)> {
    let mut inside = false;
    let mut found = Vec::new();
    for line in text.lines() {
        if line.starts_with('[') {
            inside = line.trim() == header;
        } else if inside {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = line.split_once('=').unwrap_or_else(|| panic!("`{line}`"));
            found.push((
                name.trim().to_owned(),
                value.trim().trim_matches('"').to_owned(),
            ));
        }
    }
    found
}

/// `tables` without the entry `name`; the entry must be there, or the control proves nothing.
fn without_entry(tables: &str, name: &str) -> String {
    let mut kept = Vec::new();
    let mut removed = 0;
    for line in tables.lines() {
        let is_entry = line
            .strip_prefix(name)
            .is_some_and(|rest| rest.trim_start().starts_with('='));
        if is_entry {
            removed += 1;
        } else {
            kept.push(line);
        }
    }
    assert_eq!(
        removed, 1,
        "`{name}` must be one live entry of the root table"
    );
    kept.join("\n") + "\n"
}

/// What one lint report says: the lint code, its level and the fixture file it points at.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Report {
    file: String,
    code: String,
    level: String,
}

/// The `lib.rs` of the probe: one module per fixture source.
fn probe_lib() -> String {
    let mut modules: Vec<String> = fs::read_dir(fixture_sources())
        .expect("fixture sources")
        .map(|entry| {
            let name = entry
                .expect("fixture entry")
                .file_name()
                .into_string()
                .expect("name");
            name.strip_suffix(".rs")
                .unwrap_or_else(|| panic!("`{name}` is no source"))
                .to_owned()
        })
        .collect();
    modules.sort();
    let declarations = modules
        .iter()
        .map(|module| format!("pub mod {module};"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("//! Probe crate.\n{declarations}\n")
}

/// Builds the fixtures with `lint_tables` and returns every report of the compiler and clippy.
fn run_clippy(label: &str, lint_tables: &str) -> Vec<Report> {
    run_clippy_with(label, lint_tables, None)
        .into_iter()
        .map(|(report, _)| report)
        .collect()
}

/// [`run_clippy`] with the text of `at_limit.rs` replaced when `at_limit` is given, and the
/// message of every report beside it.
fn run_clippy_with(
    label: &str,
    lint_tables: &str,
    at_limit: Option<&str>,
) -> Vec<(Report, String)> {
    let probe = std::env::temp_dir().join(format!("td-ps1378-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&probe);
    fs::create_dir_all(probe.join("src")).expect("create probe");
    fs::write(
        probe.join("Cargo.toml"),
        format!(
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lints]\nworkspace = true\n\n[workspace]\n\n{lint_tables}"
        ),
    )
    .expect("write manifest");
    fs::copy(
        repository_root().join("clippy.toml"),
        probe.join("clippy.toml"),
    )
    .expect("copy root clippy.toml");
    fs::write(probe.join("src/lib.rs"), probe_lib()).expect("write lib");
    for entry in fs::read_dir(fixture_sources()).expect("fixture sources") {
        let entry = entry.expect("fixture entry");
        fs::copy(entry.path(), probe.join("src").join(entry.file_name())).expect("copy fixture");
    }
    if let Some(text) = at_limit {
        fs::write(probe.join("src").join(format!("{AT_LIMIT}.rs")), text).expect("write at_limit");
    }

    let output = cargo_command()
        .args([
            "clippy",
            "--offline",
            "--message-format=json",
            "--manifest-path",
        ])
        .arg(probe.join("Cargo.toml"))
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_TARGET_DIR", probe.join("target"))
        .output()
        .expect("cargo clippy can be started");
    let _ = fs::remove_dir_all(&probe);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut reports = Vec::new();
    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value["reason"] != "compiler-message" {
            continue;
        }
        let message = &value["message"];
        let Some(code) = message["code"]["code"].as_str() else {
            // The summary lines ("aborting due to ...", "... emitted") carry no code.
            continue;
        };
        let file = message["spans"]
            .as_array()
            .and_then(|spans| spans.iter().find(|span| span["is_primary"] == true))
            .and_then(|span| span["file_name"].as_str())
            .unwrap_or("")
            .to_owned();
        reports.push((
            Report {
                file,
                code: code.to_owned(),
                level: message["level"].as_str().unwrap_or("").to_owned(),
            },
            message["message"].as_str().unwrap_or("").to_owned(),
        ));
    }
    reports.sort();
    reports
}

fn report(lint: &str, level: &str) -> Report {
    report_in(lint, lint, level)
}

/// The reports the live tables must give: each gated file once at level error, the module-level
/// gate once at level error, and nothing for `at_limit.rs`.
fn expected_reports() -> Vec<Report> {
    let mut expected: Vec<Report> = GATED
        .iter()
        .map(|(lint, _)| *lint)
        .chain([MODULE_LEVEL])
        .map(|lint| report(lint, "error"))
        .collect();
    expected.sort();
    expected
}

#[test]
fn each_gated_lint_fires_once_in_its_own_file_and_nothing_fires_at_the_limit() {
    let reports = run_clippy("live", &live_workspace_lints());
    assert_eq!(
        reports,
        expected_reports(),
        "every gated file must report its lint once at level error, and nothing else may be reported"
    );
}

#[test]
fn a_gated_file_falls_silent_when_its_entry_leaves_the_live_table() {
    let live = live_workspace_lints();
    for (lint, fallback) in GATED {
        let reports = run_clippy(&format!("without-{lint}"), &without_entry(&live, lint));
        let mut expected = expected_reports();
        expected.retain(|expected| expected.code != format!("clippy::{lint}"));
        expected.extend(fallback.map(|level| report(lint, level)));
        expected.sort();
        assert_eq!(
            reports, expected,
            "without the `{lint}` entry its file must not report it at level error and the others must be unchanged"
        );
    }
}

#[test]
fn no_run_reports_an_unknown_lint() {
    let live = live_workspace_lints();
    let misspelled = live.replace("too_many_lines = ", "too_many_line = ");
    assert_ne!(
        misspelled, live,
        "the control needs a live `too_many_lines` entry to misspell"
    );
    let reports = run_clippy("misspelled", &misspelled);
    assert!(
        reports
            .iter()
            .any(|report| UNKNOWN_LINT_CODES.contains(&report.code.as_str())),
        "a misspelled entry must be reported as an unknown lint, got {reports:?}"
    );
    let live_reports = run_clippy("unknown-live", &live);
    assert!(
        live_reports
            .iter()
            .all(|report| !UNKNOWN_LINT_CODES.contains(&report.code.as_str())),
        "the live table names an unknown lint: {live_reports:?}"
    );
}

#[test]
fn the_fixture_files_equal_the_gated_entries_of_the_live_table() {
    let manifest = read("Cargo.toml");
    let table: BTreeSet<String> = entries(&manifest, "[workspace.lints.clippy]")
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| !OTHER_ENTRIES.contains(&name.as_str()))
        .collect();
    let gated: BTreeSet<String> = GATED.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(
        table, gated,
        "every gated entry of the root table needs a fixture and a listed name, and the reverse"
    );

    let files: BTreeSet<String> = fs::read_dir(fixture_sources())
        .expect("fixture sources")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .trim_end_matches(".rs")
                .to_owned()
        })
        .collect();
    let mut expected = gated;
    expected.insert(MODULE_LEVEL.to_owned());
    expected.insert(AT_LIMIT.to_owned());
    assert_eq!(
        files, expected,
        "one fixture file per gate, plus the at-limit file"
    );
}

#[test]
fn every_gated_entry_is_deny_in_the_root_table_and_in_both_unsafe_leaves() {
    let root = read("Cargo.toml");
    let win32 = read("crates/win32/Cargo.toml");
    let darwin = read("crates/darwin/Cargo.toml");
    for (lint, _) in GATED {
        for (label, text, header) in [
            ("root", &root, "[workspace.lints.clippy]"),
            ("win32 leaf", &win32, "[lints.clippy]"),
            ("darwin leaf", &darwin, "[lints.clippy]"),
        ] {
            let found: Vec<_> = entries(text, header)
                .into_iter()
                .filter(|(name, _)| name == lint)
                .collect();
            assert_eq!(
                found,
                [(lint.to_owned(), "deny".to_owned())],
                "{label} must carry `{lint} = \"deny\"` once: a leaf does not inherit (ADR 0004 sections 11 and 15)"
            );
        }
    }
}

#[test]
fn the_wildcard_gate_is_a_module_level_deny_and_not_a_workspace_entry() {
    let manifest = read("Cargo.toml");
    assert!(
        entries(&manifest, "[workspace.lints.clippy]")
            .iter()
            .all(|(name, _)| name != MODULE_LEVEL),
        "`{MODULE_LEVEL}` is not workspace-wide: it is denied in the modules of the state tables only"
    );
    let fixture =
        fs::read_to_string(fixture_sources().join(format!("{MODULE_LEVEL}.rs"))).expect("fixture");
    assert!(
        fixture.contains(&format!("#![deny(clippy::{MODULE_LEVEL})]")),
        "the fixture must carry the inner `deny` line the state-table modules carry"
    );
}

/// The threshold key `text`, the text of a `clippy.toml`, sets, if any.
fn threshold_key(text: &str) -> Option<&'static str> {
    THRESHOLD_KEYS.into_iter().find(|key| text.contains(key))
}

#[test]
fn a_planted_threshold_is_found_in_a_clippy_toml() {
    for key in THRESHOLD_KEYS {
        assert_eq!(
            threshold_key(&format!("allow-unwrap-in-tests = true\n{key} = 30\n")),
            Some(key)
        );
    }
    assert_eq!(threshold_key("allow-unwrap-in-tests = true\n"), None);
}

#[test]
fn no_clippy_toml_sets_a_threshold() {
    let mut files = vec![repository_root().join("clippy.toml")];
    for member in fs::read_dir(repository_root().join("crates")).expect("crates") {
        files.push(member.expect("member").path().join("clippy.toml"));
    }
    let mut seen = 0;
    for file in files.iter().filter(|file| file.is_file()) {
        seen += 1;
        let text = fs::read_to_string(file).expect("clippy.toml");
        assert_eq!(
            threshold_key(&text),
            None,
            "{} sets a threshold: thresholds stay at the clippy defaults, because clippy reads the nearest file only",
            file.display()
        );
    }
    assert!(
        seen > 1,
        "the root file and the member files must be found, saw {seen}"
    );
}

/// `at_limit.rs` with each limit crossed by one step.
fn nudged_at_limit() -> [(&'static str, String); 4] {
    let source =
        fs::read_to_string(fixture_sources().join(format!("{AT_LIMIT}.rs"))).expect("at_limit");
    let nudge = |old: &str, new: &str| {
        assert_eq!(
            source.matches(old).count(),
            1,
            "the nudge needs `{old}` once in at_limit.rs"
        );
        source.replace(old, new)
    };
    [
        (
            "too_many_arguments",
            nudge(
                "    seventh: u32,\n) -> u32 {\n    first + second + third + fourth + fifth + sixth + seventh\n",
                "    seventh: u32,\n    eighth: u32,\n) -> u32 {\n    first + second + third + fourth + fifth + sixth + seventh + eighth\n",
            ),
        ),
        (
            "too_many_lines",
            nudge(
                "pub fn limit_body() -> u32 {\n    let mut total = 0_u32;\n",
                "pub fn limit_body() -> u32 {\n    let mut total = 0_u32;\n    total += 1;\n",
            ),
        ),
        (
            "cognitive_complexity",
            nudge(
                "pub fn limit_complexity(values: [u32; 24]) -> u32 {\n    let mut total = 0_u32;\n",
                "pub fn limit_complexity(values: [u32; 25]) -> u32 {\n    let mut total = 0_u32;\n    if values[24] > 0 {\n        total += 1;\n    }\n",
            ),
        ),
        (
            MODULE_LEVEL,
            nudge(
                "        State::Closed => \"closed\",\n        State::Failed => \"failed\",\n",
                "        other => {\n            let _ = other;\n            \"failed\"\n        }\n",
            ),
        ),
    ]
}

#[test]
fn the_at_limit_file_sits_exactly_on_each_limit() {
    let live = live_workspace_lints();
    for (lint, nudged) in nudged_at_limit() {
        let reports = run_clippy_with(&format!("nudge-{lint}"), &live, Some(&nudged));
        let hits: Vec<_> = reports
            .iter()
            .filter(|(report, _)| report.file == format!("src/{AT_LIMIT}.rs"))
            .map(|(report, _)| report)
            .collect();
        assert_eq!(
            hits,
            [&report_in(AT_LIMIT, lint, "error")],
            "one step over the limit of `{lint}` must be reported in at_limit.rs, so the file sits on it"
        );
    }
}

fn report_in(file: &str, lint: &str, level: &str) -> Report {
    Report {
        file: format!("src/{file}.rs"),
        code: format!("clippy::{lint}"),
        level: level.to_owned(),
    }
}

#[test]
fn each_refusal_names_the_measure_and_the_limit() {
    let messages: Vec<(String, String)> =
        run_clippy_with("messages", &live_workspace_lints(), None)
            .into_iter()
            .map(|(report, message)| (report.code, message))
            .collect();
    for (code, measure) in [
        ("clippy::too_many_arguments", "(8/7)"),
        ("clippy::too_many_lines", "(101/100)"),
        ("clippy::cognitive_complexity", "(26/25)"),
    ] {
        assert!(
            messages
                .iter()
                .any(|(found, message)| found == code && message.contains(measure)),
            "{code} must print its measure and its limit `{measure}`, got {messages:?}"
        );
    }
}

/// How many lines of `text` are the live deny line: the line at column 0, followed by nothing or by
/// a `//` comment (a line comment cannot open anything), with only blank lines and `//` lines (the
/// SPDX header, `//!` docs) before it. The scan stops at the first other line, so a line inside a
/// block comment, a string or a bracket, or after an item or another attribute, is never counted:
/// no preamble line can open something that the deny line then sits inside.
fn deny_lines(text: &str) -> usize {
    let mut count = 0;
    for line in text.lines() {
        let is_deny = line
            .strip_prefix(DENY_LINE)
            .is_some_and(|rest| rest.trim_end().is_empty() || rest.starts_with(" //"));
        if is_deny {
            count += 1;
        } else if !(line.trim().is_empty() || line.starts_with("//")) {
            break;
        }
    }
    count
}

#[test]
fn a_planted_text_counts_the_deny_line_only_where_it_is_live() {
    let live = format!("// SPDX\n//! docs\n{DENY_LINE} // state table\nuse std::fs;\n");
    assert_eq!(deny_lines(&live), 1);
    assert_eq!(
        deny_lines(&format!("{live}{DENY_LINE}\n")),
        1,
        "after an item"
    );
    assert_eq!(deny_lines("//! docs\nuse std::fs;\n"), 0, "no line");
    assert_eq!(deny_lines(&format!("// {DENY_LINE}\n")), 0, "a comment");
    assert_eq!(
        deny_lines(&format!("    {DENY_LINE}\n")),
        0,
        "not at column 0"
    );
    assert_eq!(
        deny_lines("#![deny(clippy::wildcard_enum_match_arm, unused)]\n"),
        0,
        "another attribute"
    );
    assert_eq!(
        deny_lines(&format!("//! docs\n/*\n{DENY_LINE}\n*/\nuse std::fs;\n")),
        0,
        "inside a block comment"
    );
    assert_eq!(
        deny_lines(&format!(
            "//! docs\nuse std::fs;\nconst TEXT: &str = r#\"\n{DENY_LINE}\n\"#;\n"
        )),
        0,
        "kept in a raw string after the real line was deleted"
    );
    assert_eq!(
        deny_lines(&format!(
            "//! docs\n#![forbid(unsafe_code)]\n{DENY_LINE}\nuse std::fs;\n"
        )),
        0,
        "after another inner attribute the scan fails closed"
    );
    assert_eq!(
        deny_lines(&format!(
            "#![forbid(unsafe_code)] /* ]\n{DENY_LINE}\n*/\nuse std::fs;\n"
        )),
        0,
        "a preamble line that opens a block comment"
    );
    assert_eq!(
        deny_lines(&format!(
            "#![cfg_attr(any(), doc = \"]\n{DENY_LINE}\n\")]\nuse std::fs;\n"
        )),
        0,
        "a preamble line that opens a string"
    );
    assert_eq!(
        deny_lines(&format!("//! docs\n{DENY_LINE} /*\n*/\nuse std::fs;\n")),
        0,
        "the deny line followed by a block comment opener"
    );
    assert_eq!(
        deny_lines(&format!(
            "#![cfg_attr(\n    test,\n    allow(unused)\n)]\n{DENY_LINE}\n"
        )),
        0,
        "after a multi-line attribute the scan fails closed"
    );
}

/// Every Rust file under `directory`, but `target/`.
fn rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).expect("directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                rust_files(&path, found);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn the_state_table_modules_carry_the_deny_line_exactly() {
    for module in STATE_TABLE_MODULES {
        assert_eq!(
            deny_lines(&read(module)),
            1,
            "{module} must carry the deny line once (spec 3.2.1, code-style.md \"Device and grant states\")"
        );
    }
    let mut files = Vec::new();
    rust_files(&repository_root().join("crates"), &mut files);
    let carriers: BTreeSet<String> = files
        .iter()
        .filter(|file| deny_lines(&fs::read_to_string(file).expect("source")) > 0)
        .map(|file| {
            file.strip_prefix(repository_root())
                .expect("inside the repository")
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect();
    let listed: BTreeSet<String> = STATE_TABLE_MODULES
        .iter()
        .map(|module| (*module).to_owned())
        .collect();
    assert_eq!(
        carriers, listed,
        "the files that carry the deny line must be exactly STATE_TABLE_MODULES, both directions"
    );
}
