// SPDX-License-Identifier: AGPL-3.0-only
//! The unsafe-leaf rule on planted manifests and planted `cargo metadata` entries.

use super::{
    Where, check_leaf_table, check_windows_sys, forbids_unsafe, lint_table, lints_override,
};
use crate::metadata::Member;
use crate::report::{Report, Rule};
use crate::rules;
use serde_json::{Value, json};
use std::path::PathBuf;

const ROOT: &str = r#"
[workspace]
members = [
    "crates/a",
]

[workspace.lints.rust]
# why
unsafe_code = "forbid"
missing_docs = "deny"
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(pigeon_keys_audit)'] }

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
"#;

const LEAF: &str = r#"
[package]
name = "pigeon-win32"

[lints.rust]
unsafe_code = "deny"
missing_docs = "deny"
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(pigeon_keys_audit)'] }

[lints.clippy]
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "deny"
"#;

fn root_table() -> super::LintTable {
    lint_table(ROOT, Where::Workspace).unwrap()
}

fn leaf_findings(leaf: &str) -> Vec<String> {
    let mut report = Report::default();
    check_leaf_table(leaf, &root_table(), &mut report);
    report
        .violations
        .iter()
        .inspect(|violation| assert_eq!(violation.rule, Rule::UnsafeLeaf))
        .map(|violation| violation.detail.clone())
        .collect()
}

fn override_lines(manifest: &str) -> Vec<usize> {
    lints_override(manifest)
        .iter()
        .map(|hit| hit.line)
        .collect()
}

#[test]
fn the_root_table_is_read_with_the_values_normalised() {
    let table = root_table();
    assert!(forbids_unsafe(&table));
    assert_eq!(
        table[&("rust".to_owned(), "unexpected_cfgs".to_owned())],
        "{level=\"warn\",check-cfg=[\"cfg(pigeon_keys_audit)\"]}"
    );
    assert_eq!(table.len(), 5);
}

#[test]
fn a_root_that_does_not_forbid_unsafe_code_is_not_forbidding() {
    for text in [
        "[workspace.lints.rust]\nunsafe_code = \"deny\"\n",
        "[workspace.lints.rust]\nunsafe_code = \"allow\"\n",
        "[workspace.lints.rust]\nmissing_docs = \"deny\"\n",
        "[workspace.lints.rust]\nunsafe_code = { level = \"forbid\", priority = 1 }\n",
        "",
    ] {
        assert!(
            !forbids_unsafe(&lint_table(text, Where::Workspace).unwrap()),
            "{text}"
        );
    }
}

#[test]
fn a_member_with_workspace_true_and_nothing_else_inherits() {
    for text in [
        "[package]\nname = \"x\"\n\n[lints]\nworkspace = true\n",
        "[lints]\nworkspace = true # inherit\n",
        "[package]\nname = \"x\"\n\n[lints]\n \"workspace\" = true\n",
        "lints.workspace = true\n[package]\nname = \"x\"\n",
        "lints = { workspace = true }\n[package]\nname = \"x\"\n",
        "[dependencies]\nlints = \"1\"\n\n[lints]\nworkspace = true\n",
    ] {
        assert!(
            override_lines(text).is_empty(),
            "{text}: {:?}",
            lints_override(text)
        );
    }
}

#[test]
fn a_member_without_the_inheritance_line_is_a_finding() {
    for text in [
        "",
        "[package]\nname = \"x\"\n",
        "[lints]\n",
        "[lints]\nworkspace = false\n",
    ] {
        assert!(!override_lines(text).is_empty(), "{text}");
    }
}

#[test]
fn every_spelling_of_a_lints_override_in_a_member_is_a_finding() {
    for (text, line) in [
        (
            "[lints]\nworkspace = true\n\n[lints.rust]\nunsafe_code = \"allow\"\n",
            4,
        ),
        ("[lints]\nworkspace = true\n[lints.rust]\n", 3),
        (
            "[lints.rust]\nunsafe_code = \"allow\"\n[lints]\nworkspace = true\n",
            1,
        ),
        (
            "[lints]\nworkspace = true\nrust.unsafe_code = \"allow\"\n",
            3,
        ),
        (
            "[lints]\nworkspace = true\nrust = { unsafe_code = \"allow\" }\n",
            3,
        ),
        (
            "lints.rust.unsafe_code = \"allow\"\n[lints]\nworkspace = true\n",
            1,
        ),
        (
            "lints = { workspace = true, rust = { unsafe_code = \"allow\" } }\n",
            1,
        ),
        (
            "[lints]\nworkspace = true\nclippy.pedantic = \"allow\"\n",
            3,
        ),
        ("[lints]\nworkspace = true\n[lints.\"rust\"]\n", 3),
        (
            "[ lints . rust ]\nunsafe_code = \"allow\"\n[lints]\nworkspace = true\n",
            1,
        ),
        (
            "[lints]\nworkspace = true\n[workspace]\nlints = { rust = { unsafe_code = \"allow\" } }\n",
            4,
        ),
        (
            "[lints]\nworkspace = true\n[workspace.lints.rust]\nunsafe_code = \"allow\"\n",
            3,
        ),
    ] {
        let lines = override_lines(text);
        assert!(lines.contains(&line), "{text}: {lines:?}");
    }
}

#[test]
fn a_line_the_scan_cannot_read_in_a_lints_table_is_a_finding() {
    assert!(override_lines("[lints]\nworkspace = true\nthis is not toml\n").contains(&3));
}

#[test]
fn the_leaf_table_that_matches_the_adr_has_no_finding() {
    assert_eq!(leaf_findings(LEAF), Vec::<String>::new());
}

#[test]
fn a_leaf_table_that_lowers_anything_but_unsafe_code_is_a_finding() {
    for (from, to) in [
        ("missing_docs = \"deny\"", "missing_docs = \"allow\""),
        ("unwrap_used = \"deny\"", "unwrap_used = \"warn\""),
        ("unsafe_code = \"deny\"", "unsafe_code = \"allow\""),
        ("unsafe_code = \"deny\"", "unsafe_code = \"forbid\""),
        (
            "undocumented_unsafe_blocks = \"deny\"",
            "undocumented_unsafe_blocks = \"warn\"",
        ),
        (
            "multiple_unsafe_ops_per_block = \"deny\"",
            "multiple_unsafe_ops_per_block = \"allow\"",
        ),
        (
            "pedantic = { level = \"warn\", priority = -1 }",
            "pedantic = { level = \"allow\", priority = -1 }",
        ),
        (
            "check-cfg = ['cfg(pigeon_keys_audit)']",
            "check-cfg = ['cfg(other)']",
        ),
    ] {
        let leaf = LEAF.replace(from, to);
        assert_ne!(leaf, LEAF, "{from}");
        assert!(!leaf_findings(&leaf).is_empty(), "{to}");
    }
}

#[test]
fn a_leaf_table_with_a_missing_or_an_extra_entry_is_a_finding() {
    for leaf in [
        LEAF.replace("missing_docs = \"deny\"\n", ""),
        LEAF.replace("undocumented_unsafe_blocks = \"deny\"\n", ""),
        LEAF.replace("multiple_unsafe_ops_per_block = \"deny\"\n", ""),
        format!("{LEAF}expect_used = \"deny\"\n"),
        LEAF.replace("[lints.clippy]\n", "[lints.clippy]\nall = \"allow\"\n"),
        "[package]\nname = \"pigeon-win32\"\n\n[lints]\nworkspace = true\n".to_owned(),
    ] {
        assert!(!leaf_findings(&leaf).is_empty(), "{leaf}");
    }
}

#[test]
fn a_leaf_table_in_a_spelling_the_scan_cannot_read_is_a_finding() {
    for leaf in [
        LEAF.replace(
            "[lints.rust]\nunsafe_code = \"deny\"",
            "[lints.rust]\nunsafe_code.level = \"deny\"",
        ),
        format!("{LEAF}\n[lints.clippy.pedantic]\nlevel = \"warn\"\n"),
        format!("{LEAF}lints.rust.unsafe_code = \"allow\"\n"),
        LEAF.replace(
            "missing_docs = \"deny\"",
            "missing_docs = \"deny\"\nmissing_docs = \"allow\"",
        ),
    ] {
        assert!(!leaf_findings(&leaf).is_empty(), "{leaf}");
    }
}

fn leaf_package(dependencies: &Value, features: &Value) -> Value {
    json!({"name": "pigeon-win32", "version": "0.0.0", "dependencies": dependencies, "features": features})
}

fn sys_findings(dependencies: &Value, features: &Value) -> Vec<String> {
    let package = leaf_package(dependencies, features);
    let leaf = Member {
        name: rules::WIN32_CRATE,
        version: "0.0.0",
        package: &package,
        directory: PathBuf::from("."),
    };
    let mut report = Report::default();
    check_windows_sys(&leaf, &mut report).unwrap();
    report
        .violations
        .iter()
        .map(|violation| violation.detail.clone())
        .collect()
}

fn sys_entry(features: &[&str]) -> Value {
    json!({
        "name": "windows-sys", "req": "^0.61.2", "kind": null, "rename": null,
        "uses_default_features": false, "features": features,
        "target": "cfg(windows)"
    })
}

fn closed_list() -> Vec<&'static str> {
    rules::WIN32_SYS_FEATURES.to_vec()
}

#[test]
fn the_closed_feature_list_is_sorted_and_free_of_duplicates() {
    let mut sorted = closed_list();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, closed_list());
}

#[test]
fn the_exact_closed_list_passes() {
    let entry = sys_entry(&closed_list());
    assert_eq!(
        sys_findings(&json!([entry]), &json!({})),
        Vec::<String>::new()
    );
}

#[test]
fn the_order_of_the_features_does_not_matter() {
    let mut reversed = closed_list();
    reversed.reverse();
    let entry = sys_entry(&reversed);
    assert_eq!(
        sys_findings(&json!([entry]), &json!({})),
        Vec::<String>::new()
    );
}

#[test]
fn an_extra_feature_a_missing_feature_or_a_duplicate_is_a_finding() {
    let mut extra = closed_list();
    extra.push("Win32_UI_WindowsAndMessaging");
    let mut missing = closed_list();
    missing.pop();
    let mut doubled = closed_list();
    doubled.push("Win32_Foundation");
    for features in [extra, missing, doubled, Vec::new()] {
        let entry = sys_entry(&features);
        assert_eq!(
            sys_findings(&json!([entry]), &json!({})).len(),
            1,
            "{features:?}"
        );
    }
}

#[test]
fn a_second_windows_sys_entry_is_judged_like_the_first() {
    let mut dev = sys_entry(&["Win32_UI_Input_KeyboardAndMouse"]);
    dev["kind"] = json!("dev");
    let good = sys_entry(&closed_list());
    assert_eq!(sys_findings(&json!([good, dev]), &json!({})).len(), 1);
}

#[test]
fn a_leaf_feature_that_turns_on_a_windows_sys_feature_is_a_finding() {
    let entry = sys_entry(&closed_list());
    for forward in ["windows-sys/Win32_UI", "windows-sys?/Win32_UI"] {
        let found = sys_findings(&json!([entry]), &json!({"wide": [forward]}));
        assert_eq!(found.len(), 1, "{forward}");
        assert!(found[0].contains("feature `wide`"), "{found:?}");
    }
    assert_eq!(
        sys_findings(&json!([entry]), &json!({"other": ["dep:zeroize"]})),
        Vec::<String>::new()
    );
}

#[test]
fn other_dependencies_of_the_leaf_are_not_judged_here() {
    let zeroize = json!({"name": "zeroize", "req": "^1", "kind": null, "rename": null,
        "uses_default_features": true, "features": []});
    assert_eq!(
        sys_findings(&json!([zeroize]), &json!({})),
        Vec::<String>::new()
    );
}

const FAKE_INHERITANCE: &str = "[package]\nname = \"pigeon-proto\"\ndescription = \"\"\"\n[lints]\nworkspace = true\n# \"\"\"\n";

#[test]
fn a_multi_line_string_that_fakes_the_inheritance_is_a_finding() {
    let hits = lints_override(FAKE_INHERITANCE);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].line, 3);
    assert!(hits[0].detail.contains("multi-line string"), "{hits:?}");
    let literal = FAKE_INHERITANCE.replace("\"\"\"", "'''");
    assert_eq!(
        lints_override(&literal).len(),
        1,
        "the literal form is refused too"
    );
}

#[test]
fn a_multi_line_string_in_the_root_or_the_leaf_manifest_is_refused_by_the_table_reader() {
    let fake_forbid = "[workspace.lints.rust]\nmissing_docs = \"deny\"\n[workspace.package]\ndescription = \"\"\"\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n\"\"\"\n";
    let refused = lint_table(fake_forbid, Where::Workspace).unwrap_err();
    assert!(refused.detail.contains("multi-line string"), "{refused:?}");
    assert_eq!(refused.line, 4);
    let fake_entry = LEAF.replace("[package]\n", "[package]\ndescription = \"\"\"\n[lints.clippy]\nundocumented_unsafe_blocks = \"deny\"\n\"\"\"\n");
    assert_eq!(leaf_findings(&fake_entry).len(), 1);
}
