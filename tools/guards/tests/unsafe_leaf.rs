// SPDX-License-Identifier: AGPL-3.0-only
//! `unsafe_code` stays `forbid` in every member but the Win32 leaf (ADR 0004 section 11):
//! the compiler half. `rustc` refuses an `allow(unsafe_code)` under the workspace `forbid` (error
//! E0453), whatever its spelling. The probe runs the real lints table of the root `Cargo.toml`
//! through `cargo check` and plants each spelling (the negative control: the compiler must fire).
//! The manifest half (every member inherits the table, the leaf's own table and its `windows-sys`
//! features) is read by `metadata_check.py` and has its controls in `tests/metadata_check.rs`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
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
    // own that allows `unsafe_code` compiles the block, and only the metadata check (it reads the
    // lints table of every member) stops it.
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
    // build files that can carry the cap are gate paths (ADR 0004 section 10, row 6).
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
