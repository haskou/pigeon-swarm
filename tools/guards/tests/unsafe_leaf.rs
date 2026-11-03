// SPDX-License-Identifier: AGPL-3.0-only
//! `unsafe_code` stays `forbid` in every member but the Win32 leaf (ADR 0004 section 11,
//! PS-879), in two halves:
//!
//! - the compiler half: `rustc` refuses an `allow(unsafe_code)` under the workspace
//!   `forbid` (error E0453), whatever its spelling. The probe runs the real lints table of
//!   the root `Cargo.toml` through `cargo check` and plants each spelling (the negative
//!   control: the compiler must fire);
//! - the manifest half: `Rule::UnsafeLeaf` over fixtures, one per way a member could
//!   escape the inherited table, and the leaf's own table and `windows-sys` features.

use pigeon_guards::{Options, Report, Rule, check_workspace};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(fixture: &str) -> Report {
    check_workspace(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(fixture)
            .join("Cargo.toml"),
        &Options::default(),
    )
    .unwrap_or_else(|e| panic!("guard could not run on {fixture}: {e}"))
}

/// `(crate, detail)` of every unsafe-leaf violation of `report`.
fn unsafe_leaf(report: &Report) -> Vec<(&str, &str)> {
    report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::UnsafeLeaf)
        .map(|violation| (violation.crate_name.as_str(), violation.detail.as_str()))
        .collect()
}

fn details_of<'a>(found: &[(&'a str, &'a str)], crate_name: &str) -> Vec<&'a str> {
    found
        .iter()
        .filter(|(name, _)| *name == crate_name)
        .map(|(_, detail)| *detail)
        .collect()
}

#[test]
fn the_pass_fixture_and_the_edge_fixtures_have_no_unsafe_leaf_finding() {
    for fixture in ["pass", "edge-platform-win32", "bad-win32-edges"] {
        let report = run(fixture);
        assert!(
            report.members.iter().any(|name| name == "pigeon-win32"),
            "{fixture}: the leaf is not a member, so the rule did not run"
        );
        assert_eq!(
            unsafe_leaf(&report),
            Vec::<(&str, &str)>::new(),
            "{fixture}"
        );
    }
}

#[test]
fn a_workspace_without_the_leaf_is_not_judged_by_the_rule() {
    let report = run("bad-direction");
    assert_eq!(unsafe_leaf(&report), Vec::<(&str, &str)>::new());
}

#[test]
fn a_member_that_does_not_inherit_the_workspace_lints_unchanged_is_a_finding() {
    let report = run("bad-unsafe-leaf-member-table");
    let found = unsafe_leaf(&report);
    let mut crates: Vec<&str> = found.iter().map(|(name, _)| *name).collect();
    crates.sort_unstable();
    crates.dedup();
    assert_eq!(
        crates,
        ["pigeon-core", "pigeon-crypto", "pigeon-net", "pigeon-sdk"],
        "{found:#?}"
    );
    // `proto` inherits and nothing else: it is not reported, and the leaf is not either.
    assert_eq!(details_of(&found, "pigeon-proto"), Vec::<&str>::new());
    assert_eq!(details_of(&found, "pigeon-win32"), Vec::<&str>::new());
    assert!(
        details_of(&found, "pigeon-crypto")
            .iter()
            .any(|d| d.contains("[lints.rust]") && d.contains("Cargo.toml:")),
        "{found:#?}"
    );
    assert!(
        details_of(&found, "pigeon-net")
            .iter()
            .any(|d| d.contains("rust.unsafe_code")),
        "{found:#?}"
    );
    assert!(
        details_of(&found, "pigeon-sdk")
            .iter()
            .any(|d| d.contains("no `[lints] workspace = true`")),
        "{found:#?}"
    );
    assert!(
        found
            .iter()
            .all(|(_, detail)| detail.contains("ADR 0004 section 11")),
        "{found:#?}"
    );
}

#[test]
fn a_root_table_that_lowers_unsafe_code_is_a_finding() {
    let report = run("bad-unsafe-leaf-root-lowered");
    let found = unsafe_leaf(&report);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].0, "(workspace)");
    assert!(
        found[0].1.contains("unsafe_code = \"forbid\""),
        "{found:#?}"
    );
}

#[test]
fn a_leaf_table_that_differs_from_the_workspace_one_by_more_than_the_adr_names_is_a_finding() {
    let report = run("bad-unsafe-leaf-table");
    let found = unsafe_leaf(&report);
    assert!(
        found.iter().all(|(name, _)| *name == "pigeon-win32"),
        "{found:#?}"
    );
    let text: String = found
        .iter()
        .map(|(_, detail)| *detail)
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "`rust.unsafe_code` is `\"allow\"`, expected `\"deny\"`",
        "`clippy.undocumented_unsafe_blocks` is missing",
        "`clippy.disallowed_methods` is `\"warn\"`, expected `\"deny\"`",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    assert_eq!(found.len(), 3, "{found:#?}");
}

#[test]
fn a_windows_sys_feature_outside_the_closed_list_is_a_finding() {
    let report = run("bad-unsafe-leaf-features");
    let found = unsafe_leaf(&report);
    assert!(
        found.iter().all(|(name, _)| *name == "pigeon-win32"),
        "{found:#?}"
    );
    let text: String = found
        .iter()
        .map(|(_, detail)| *detail)
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "Win32_UI_WindowsAndMessaging",
        "feature `wide` turns on a `windows-sys` feature",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    assert_eq!(found.len(), 2, "{found:#?}");
}

// ---- the compiler half -------------------------------------------------------------------

/// The `[workspace.lints.rust]` table of the real root manifest, up to the next table.
fn root_rust_lints() -> String {
    let manifest = fs::read_to_string(repository_root().join("Cargo.toml")).expect("root manifest");
    let start = manifest
        .find("[workspace.lints.rust]")
        .expect("root manifest has [workspace.lints.rust]");
    let rest = &manifest[start..];
    let end = rest[1..].find("\n[").map_or(rest.len(), |at| at + 1);
    let table = rest[..end].to_owned();
    assert!(
        table.contains("unsafe_code = \"forbid\""),
        "the root table does not forbid unsafe code:\n{table}"
    );
    table
}

const UNSAFE_BLOCK: &str = "static ZERO: u8 = 0;\n\n/// Reads a byte the unsafe way.\npub fn read() -> u8 {\n    // SAFETY: probe.\n    unsafe { *(&raw const ZERO) }\n}\n";

/// Every way a member's source could try to lift `unsafe_code` under the forbid.
fn lifting_spellings() -> Vec<(&'static str, String)> {
    vec![
        ("crate-level allow", format!("//! Probe.\n#![allow(unsafe_code)]\n{UNSAFE_BLOCK}")),
        (
            "crate-level allow through cfg_attr",
            format!("//! Probe.\n#![cfg_attr(all(), allow(unsafe_code))]\n{UNSAFE_BLOCK}"),
        ),
        ("crate-level expect", format!("//! Probe.\n#![expect(unsafe_code)]\n{UNSAFE_BLOCK}")),
        (
            "item-level allow",
            "//! Probe.\nstatic ZERO: u8 = 0;\n\n/// Reads a byte.\n#[allow(unsafe_code)]\npub fn read() -> u8 {\n    // SAFETY: probe.\n    unsafe { *(&raw const ZERO) }\n}\n".to_owned(),
        ),
        (
            "module-level allow",
            "//! Probe.\nstatic ZERO: u8 = 0;\n\n/// Inner.\n#[allow(unsafe_code)]\npub mod inner {\n    /// Reads a byte.\n    pub fn read() -> u8 {\n        // SAFETY: probe.\n        unsafe { *(&raw const super::ZERO) }\n    }\n}\n".to_owned(),
        ),
        (
            "block-level allow",
            "//! Probe.\nstatic ZERO: u8 = 0;\n\n/// Reads a byte.\npub fn read() -> u8 {\n    #[allow(unsafe_code)]\n    // SAFETY: probe.\n    unsafe { *(&raw const ZERO) }\n}\n".to_owned(),
        ),
        ("no allow at all", format!("//! Probe.\n{UNSAFE_BLOCK}")),
    ]
}

/// `cargo check` of a one-member probe workspace that carries the real root `unsafe_code`
/// table and `member_lints` as the member's lints table; returns (success, stderr).
fn check_probe(label: &str, member_lints: &str, source: &str) -> (bool, String) {
    check_probe_with_flags(label, member_lints, source, None)
}

/// The one variable of the build environment (ADR 0004 section 10, row 7) whose flags are
/// separated by the unit separator `0x1f` instead of spaces.
const ENCODED_RUSTFLAGS: &str = "CARGO_ENCODED_RUSTFLAGS";

/// The host triple that `cargo -vV` prints (`host: aarch64-apple-darwin`).
fn host_triple() -> String {
    let output = Command::new(env!("CARGO"))
        .arg("-vV")
        .output()
        .expect("cargo -vV can be started");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("cargo -vV names the host")
        .trim()
        .to_owned()
}

/// `CARGO_TARGET_<HOST>_RUSTFLAGS`: upper case, `-` and `.` read as `_` (cargo documentation).
fn host_target_rustflags_variable() -> String {
    let triple: String = host_triple()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("CARGO_TARGET_{triple}_RUSTFLAGS")
}

/// [`check_probe`] with `flags` (space separated) in the build variable `variable` when given.
/// `CARGO_ENCODED_RUSTFLAGS` joins the flags with the unit separator `0x1f`, the others with a
/// space. Every variable that carries flags is removed first, so only the given one is set.
fn check_probe_with_flags(
    label: &str,
    member_lints: &str,
    source: &str,
    flags: Option<(&str, &str)>,
) -> (bool, String) {
    let slug: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let probe = std::env::temp_dir().join(format!(
        "pigeon-guards-forbid-probe-{}-{slug}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&probe);
    fs::create_dir_all(probe.join("src")).expect("create probe");
    fs::write(
        probe.join("Cargo.toml"),
        format!(
            "[package]\nname = \"probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n{member_lints}\n[workspace]\n\n{}",
            root_rust_lints()
        ),
    )
    .expect("write manifest");
    fs::write(probe.join("src/lib.rs"), source).expect("write source");
    let mut command = Command::new(env!("CARGO"));
    command
        .args(["check", "--offline", "--manifest-path"])
        .arg(probe.join("Cargo.toml"))
        .env_remove("RUSTFLAGS")
        .env_remove(ENCODED_RUSTFLAGS)
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove(host_target_rustflags_variable())
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_TARGET_DIR", probe.join("target"));
    if let Some((variable, flags)) = flags {
        let value = if variable == ENCODED_RUSTFLAGS {
            flags.replace(' ', "\u{1f}")
        } else {
            flags.to_owned()
        };
        command.env(variable, value);
    }
    let output = command.output().expect("cargo check can be started");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::remove_dir_all(&probe);
    (output.status.success(), stderr)
}

#[test]
fn rustc_refuses_every_spelling_of_allow_unsafe_code_under_the_workspace_forbid() {
    let inherits = "[lints]\nworkspace = true\n";
    for (label, source) in lifting_spellings() {
        let (success, stderr) = check_probe(label, inherits, &source);
        assert!(!success, "{label}: the probe compiled:\n{stderr}");
        if label == "no allow at all" {
            assert!(
                stderr.contains("usage of an `unsafe` block"),
                "{label}: the plain block is not reported:\n{stderr}"
            );
        } else {
            assert!(stderr.contains("E0453"), "{label}: no E0453:\n{stderr}");
        }
    }
}

#[test]
fn the_probe_compiles_when_the_member_lowers_the_table_itself_so_the_manifest_rule_is_needed() {
    // The positive control of the manifest half: a member with a `[lints.rust]` table of its
    // own that allows `unsafe_code` compiles the block, and only `Rule::UnsafeLeaf` stops it.
    let own_table = "[lints.rust]\nunsafe_code = \"allow\"\n";
    let (success, stderr) = check_probe(
        "own table",
        own_table,
        &format!("//! Probe.\n{UNSAFE_BLOCK}"),
    );
    assert!(
        success,
        "a member with its own table compiles an unsafe block:\n{stderr}"
    );
}

#[test]
fn only_the_lint_cap_lifts_the_forbid_from_outside_the_manifests() {
    // Records what ADR 0004 section 11 item 5 states: a lint flag does not lift a `forbid`; the
    // cap does (`allow` and `warn` for a bare block, `deny` for a source `allow`; `forbid` is the
    // one harmless level) through each of the four variables that carry rustc flags, and the
    // lint-suppression rule is what refuses the cap in the build files.
    let inherits = "[lints]\nworkspace = true\n";
    let source = format!("//! Probe.\n{UNSAFE_BLOCK}");
    for flags in [
        "-A unsafe_code",
        "-A warnings",
        "-W unsafe_code",
        "-D unsafe_code",
        "--force-warn unsafe_code",
    ] {
        let (success, stderr) =
            check_probe_with_flags(flags, inherits, &source, Some(("RUSTFLAGS", flags)));
        assert!(!success, "`{flags}` lifted the forbid:\n{stderr}");
    }
    let target_variable = host_target_rustflags_variable();
    for variable in [
        "RUSTFLAGS",
        ENCODED_RUSTFLAGS,
        "CARGO_BUILD_RUSTFLAGS",
        target_variable.as_str(),
    ] {
        for flags in ["--cap-lints allow", "--cap-lints warn"] {
            let label = format!("{variable} {flags}");
            let (success, stderr) =
                check_probe_with_flags(&label, inherits, &source, Some((variable, flags)));
            assert!(
                success,
                "`{flags}` in `{variable}` no longer lifts the forbid, update ADR 0004 section 11:\n{stderr}"
            );
        }
    }
}

#[test]
fn the_cap_level_deny_lifts_a_source_allow_and_forbid_still_refuses_it() {
    // The holder correction of SL-PS918: under the manifest `forbid(unsafe_code)`, a
    // `--cap-lints deny` removes the E0453 refusal of a source `allow(unsafe_code)`, so
    // that source's `unsafe` block compiles; `--cap-lints forbid` is refused with E0453.
    let inherits = "[lints]\nworkspace = true\n";
    let source = format!("//! Probe.\n#![allow(unsafe_code)]\n{UNSAFE_BLOCK}");
    let (success, stderr) = check_probe_with_flags(
        "cap deny with a source allow",
        inherits,
        &source,
        Some(("RUSTFLAGS", "--cap-lints deny")),
    );
    assert!(
        success,
        "`--cap-lints deny` did not lift the forbid for a source allow:\n{stderr}"
    );
    let (success, stderr) = check_probe_with_flags(
        "cap forbid with a source allow",
        inherits,
        &source,
        Some(("RUSTFLAGS", "--cap-lints forbid")),
    );
    assert!(
        !success,
        "`--cap-lints forbid` lifted the forbid for a source allow:\n{stderr}"
    );
    assert!(stderr.contains("E0453"), "no E0453:\n{stderr}");
    // A bare block (no source `allow`) stays refused under `--cap-lints deny`: the manifest
    // `forbid` is capped to `deny`, which still refuses the block.
    let (success, stderr) = check_probe_with_flags(
        "cap deny with a bare block",
        inherits,
        &format!("//! Probe.\n{UNSAFE_BLOCK}"),
        Some(("RUSTFLAGS", "--cap-lints deny")),
    );
    assert!(
        !success,
        "`--cap-lints deny` compiled a bare unsafe block under the forbid:\n{stderr}"
    );
}

#[test]
fn a_multi_line_string_that_fakes_a_table_is_a_finding_in_the_member_the_root_and_the_leaf() {
    for (fixture, crate_name, line_text) in [
        (
            "bad-unsafe-leaf-fake-inheritance",
            "pigeon-proto",
            "Cargo.toml:8",
        ),
        (
            "bad-unsafe-leaf-fake-forbid",
            "(workspace)",
            "Cargo.toml:11",
        ),
        ("bad-unsafe-leaf-fake-entry", "pigeon-win32", "line 8"),
    ] {
        let report = run(fixture);
        let found = unsafe_leaf(&report);
        assert_eq!(found.len(), 1, "{fixture}: {found:#?}");
        assert_eq!(found[0].0, crate_name, "{fixture}");
        assert!(
            found[0].1.contains("multi-line string"),
            "{fixture}: {found:#?}"
        );
        assert!(found[0].1.contains(line_text), "{fixture}: {found:#?}");
    }
}
