// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    CRATE_MARKER, Config, check_against, entries_reaching, member_problems, parse_config,
    parse_list, render_array, version_matches,
};
use crate::lockfile::{PinRow, PinSource};
use crate::metadata::Member;
use crate::report::{Report, Rule};
use serde_json::json;
use std::path::PathBuf;

const LIST: &str = r#"
[[ban]]
path = "argon2::Argon2::fill_memory"
kind = "method"
package = "argon2"
reason = "matrix handling belongs to kdf"
source = "ADR 0002 section 2.4"

[[ban]]
path = "signature::Verifier::verify"
kind = "trait-method"
package = "signature"
version = "3"
reason = "empty context"
source = "ADR 0012 condition 5"
pinned = true

[[ban]]
path = "argon2::Params"
kind = "type"
package = "argon2"
reason = "parameters come from the header"
source = "ADR 0002 section 2.4"
"#;

fn config(methods: &[(&str, &str)], types: &[(&str, &str)]) -> Config {
    let text = format!(
        "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n{}{}",
        render_array("disallowed-methods", methods, &[]),
        render_array("disallowed-types", types, &[])
    );
    parse_config(&text).unwrap()
}

fn problems(text: &str, packages: &[(&str, &str)], parsed: &Config) -> Vec<String> {
    let list = parse_list(text).unwrap();
    member_problems(parsed, &entries_reaching(&list, packages))
}

const FULL: &[(&str, &str)] = &[("argon2", "0.5.3"), ("signature", "3.0.0")];

fn right() -> Config {
    config(
        &[
            (
                "argon2::Argon2::fill_memory",
                "matrix handling belongs to kdf",
            ),
            ("signature::Verifier::verify", "empty context"),
        ],
        &[("argon2::Params", "parameters come from the header")],
    )
}

#[test]
fn a_file_with_exactly_the_reaching_entries_is_clean() {
    assert_eq!(problems(LIST, FULL, &right()), Vec::<String>::new());
}

#[test]
fn a_missing_shared_entry_is_named() {
    let parsed = config(
        &[(
            "argon2::Argon2::fill_memory",
            "matrix handling belongs to kdf",
        )],
        &[("argon2::Params", "parameters come from the header")],
    );
    let found = problems(LIST, FULL, &parsed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("lacks the shared entry `signature::Verifier::verify`"));
}

#[test]
fn a_changed_reason_is_named() {
    let parsed = config(
        &[
            ("argon2::Argon2::fill_memory", "fine"),
            ("signature::Verifier::verify", "empty context"),
        ],
        &[("argon2::Params", "parameters come from the header")],
    );
    let found = problems(LIST, FULL, &parsed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("was changed"));
}

#[test]
fn an_extra_entry_above_the_marker_is_named() {
    let parsed = config(
        &[
            (
                "argon2::Argon2::fill_memory",
                "matrix handling belongs to kdf",
            ),
            ("signature::Verifier::verify", "empty context"),
            ("rand::rng", "x"),
        ],
        &[("argon2::Params", "parameters come from the header")],
    );
    let found = problems(LIST, FULL, &parsed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("`rand::rng` above the marker"));
}

#[test]
fn an_entry_whose_package_is_not_in_the_closure_is_extra() {
    let found = problems(LIST, &[("argon2", "0.5.3")], &right());
    assert!(
        found
            .iter()
            .any(|p| p.contains("`signature::Verifier::verify` above the marker"))
    );
}

#[test]
fn a_version_prefix_keeps_an_older_version_out() {
    let list = parse_list(LIST).unwrap();
    let reaching = entries_reaching(&list, &[("signature", "2.2.0")]);
    assert_eq!(reaching, Vec::<&super::Ban>::new());
    assert_eq!(entries_reaching(&list, &[("signature", "3.1.0")]).len(), 1);
    assert!(version_matches("0.2.2", "0.2") && !version_matches("0.25.0", "0.2"));
    assert!(version_matches("3", "3") && !version_matches("30.0.0", "3"));
}

#[test]
fn reordered_shared_entries_are_named() {
    let parsed = config(
        &[
            ("signature::Verifier::verify", "empty context"),
            (
                "argon2::Argon2::fill_memory",
                "matrix handling belongs to kdf",
            ),
        ],
        &[("argon2::Params", "parameters come from the header")],
    );
    let found = problems(LIST, FULL, &parsed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("not in the order"));
}

#[test]
fn allow_invalid_is_named_wherever_it_stands() {
    let mut parsed = right();
    parsed.methods.shared[0].allow_invalid = true;
    let found = problems(LIST, FULL, &parsed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("allow-invalid"));
    let mut below = right();
    below.types.own.push(crate::clippybans::Entry {
        path: "x::y".into(),
        reason: "r".into(),
        allow_invalid: true,
        line: 40,
    });
    assert!(
        problems(LIST, FULL, &below)
            .iter()
            .any(|p| p.contains("allow-invalid"))
    );
}

#[test]
fn a_missing_root_key_is_named() {
    let mut parsed = right();
    parsed.allow_expect_in_tests = None;
    parsed.allow_unwrap_in_tests = Some(false);
    let found = problems(LIST, FULL, &parsed);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().all(|p| p.contains("root key")));
}

#[test]
fn a_missing_array_or_marker_is_named() {
    let mut parsed = right();
    parsed.types.present = false;
    parsed.types.shared.clear();
    parsed.methods.has_marker = false;
    let found = problems(LIST, FULL, &parsed);
    assert!(
        found
            .iter()
            .any(|p| p.contains("`disallowed-types` is missing"))
    );
    assert!(found.iter().any(|p| p.contains("no crate marker")));
}

#[test]
fn a_crate_entry_below_the_marker_is_allowed_but_not_a_restatement() {
    let mut parsed = right();
    parsed.methods.own.push(crate::clippybans::Entry {
        path: "std::time::SystemTime::now".into(),
        reason: "clock".into(),
        allow_invalid: false,
        line: 30,
    });
    assert_eq!(problems(LIST, FULL, &parsed), Vec::<String>::new());
    parsed.methods.own.push(crate::clippybans::Entry {
        path: "argon2::Argon2::fill_memory".into(),
        reason: "again".into(),
        allow_invalid: false,
        line: 31,
    });
    let found = problems(LIST, FULL, &parsed);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("restates a shared entry"));
}

#[test]
fn the_marker_text_is_a_comment_line() {
    assert!(CRATE_MARKER.trim_start().starts_with('#'));
}

/// A scratch repository that holds the guard tool, removed on drop.
struct Repository(PathBuf);

impl Repository {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("td-ps748-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tools/guards")).unwrap();
        std::fs::create_dir_all(root.join("crates/member")).unwrap();
        Self(root)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.0.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

impl Drop for Repository {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const LOCK: &str = "version = 4\n\n[[package]]\nname = \"member\"\nversion = \"0.0.0\"\ndependencies = [\n \"argon2\",\n]\n\n[[package]]\nname = \"argon2\"\nversion = \"0.5.3\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

fn run(repository: &Repository) -> Vec<String> {
    let package = json!({"dependencies": []});
    let directory = std::fs::canonicalize(repository.0.join("crates/member")).unwrap();
    let members = [Member {
        name: "member",
        version: "0.0.0",
        package: &package,
        directory,
    }];
    let mut report = Report::default();
    let root = std::fs::canonicalize(&repository.0).unwrap();
    let compared = check_against(&root, &members, &[], &mut report).unwrap();
    assert!(compared > 0 || !report.violations.is_empty());
    report
        .violations
        .iter()
        .inspect(|violation| assert_eq!(violation.rule, Rule::ClippyBans))
        .map(|violation| violation.detail.clone())
        .collect()
}

const ROOT: &str = "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n";

fn ready(name: &str, list: &str) -> Repository {
    let repository = Repository::new(name);
    repository.write("tools/guards/Cargo.toml", "[package]\n");
    repository.write("tools/guards/clippy-bans.toml", list);
    repository.write("Cargo.lock", LOCK);
    repository.write("clippy.toml", ROOT);
    repository
}

const ARGON2_LIST: &str = "[[ban]]\npath = \"argon2::Params\"\nkind = \"type\"\npackage = \"argon2\"\nreason = \"r\"\nsource = \"s\"\n";

fn member_file(types: &[(&str, &str)]) -> String {
    format!(
        "{ROOT}{}{}",
        render_array("disallowed-methods", &[], &[]),
        render_array("disallowed-types", types, &[])
    )
}

#[test]
fn a_repository_that_matches_the_list_is_clean() {
    let repository = ready("clean", ARGON2_LIST);
    repository.write(
        "crates/member/clippy.toml",
        &member_file(&[("argon2::Params", "r")]),
    );
    assert_eq!(run(&repository), Vec::<String>::new());
}

#[test]
fn a_member_without_its_own_file_is_named() {
    let repository = ready("nofile", ARGON2_LIST);
    let found = run(&repository);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("no clippy.toml of its own"));
}

#[test]
fn a_hidden_clippy_toml_beside_the_file_is_named() {
    let repository = ready("hidden", ARGON2_LIST);
    repository.write(
        "crates/member/clippy.toml",
        &member_file(&[("argon2::Params", "r")]),
    );
    repository.write("crates/member/.clippy.toml", ROOT);
    assert!(run(&repository).iter().any(|p| p.contains(".clippy.toml")));
}

#[test]
fn a_removed_entry_is_named_for_the_member() {
    let repository = ready("removed", ARGON2_LIST);
    repository.write("crates/member/clippy.toml", &member_file(&[]));
    let found = run(&repository);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("lacks the shared entry `argon2::Params`"));
}

#[test]
fn a_root_file_with_a_list_or_without_keys_is_named() {
    let repository = ready("root", ARGON2_LIST);
    repository.write(
        "crates/member/clippy.toml",
        &member_file(&[("argon2::Params", "r")]),
    );
    repository.write("clippy.toml", &member_file(&[]));
    assert!(
        run(&repository)
            .iter()
            .any(|p| p.contains("root file holds the two root keys only"))
    );
    repository.write("clippy.toml", "allow-unwrap-in-tests = true\n");
    assert!(
        run(&repository)
            .iter()
            .any(|p| p.contains("allow-expect-in-tests"))
    );
}

#[test]
fn clippy_conf_dir_in_a_build_file_is_named() {
    let repository = ready("confdir", ARGON2_LIST);
    repository.write(
        "crates/member/clippy.toml",
        &member_file(&[("argon2::Params", "r")]),
    );
    repository.write(
        "justfile",
        "clippy:\n    CLIPPY_CONF_DIR=/tmp/x cargo clippy\n",
    );
    assert!(
        run(&repository)
            .iter()
            .any(|p| p.contains("CLIPPY_CONF_DIR"))
    );
}

/// A repository whose member file is right, so only the planted build file can fail.
fn clean_repository(name: &str) -> Repository {
    let repository = ready(name, ARGON2_LIST);
    repository.write(
        "crates/member/clippy.toml",
        &member_file(&[("argon2::Params", "r")]),
    );
    repository
}

fn names_conf_dir(repository: &Repository) -> bool {
    run(repository)
        .iter()
        .any(|problem| problem.contains("CLIPPY_CONF_DIR"))
}

#[test]
fn clippy_conf_dir_in_the_nextest_configuration_is_named() {
    let repository = clean_repository("confdir-nextest");
    assert!(!names_conf_dir(&repository));
    repository.write(
        ".config/nextest.toml",
        "[profile.default.env]\nCLIPPY_CONF_DIR = \"/tmp/other\"\n",
    );
    assert!(names_conf_dir(&repository));
}

#[test]
fn clippy_conf_dir_in_a_nested_file_under_tools_is_named() {
    let repository = clean_repository("confdir-nested");
    repository.write(
        "tools/ci/steps/lint.sh",
        "export CLIPPY_CONF_DIR=/tmp/other\n",
    );
    assert!(names_conf_dir(&repository));
}

#[test]
fn rust_sources_and_fixture_directories_under_tools_are_not_scanned() {
    let repository = clean_repository("confdir-skipped");
    repository.write("tools/guards/src/note.rs", "// CLIPPY_CONF_DIR\n");
    repository.write("tools/guards/fixtures/case/run.sh", "CLIPPY_CONF_DIR=x\n");
    assert!(!names_conf_dir(&repository));
}

#[test]
fn a_member_that_is_not_in_the_lock_is_a_violation_not_an_empty_closure() {
    let repository = clean_repository("nolock-member");
    repository.write("Cargo.lock", "version = 4\n");
    let problems = run(&repository);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("not a package of Cargo.lock")),
        "{problems:?}"
    );
}

#[test]
fn a_package_that_is_not_locked_is_named_so_the_entry_is_not_silent() {
    let list = ARGON2_LIST.replace("argon2", "sha3");
    let repository = ready("unlocked", &list);
    repository.write("crates/member/clippy.toml", &member_file(&[]));
    let found = run(&repository);
    assert!(
        found
            .iter()
            .any(|p| p.contains("package `sha3` is not in Cargo.lock")),
        "{found:?}"
    );
}

#[test]
fn a_rename_key_as_package_names_the_renaming_member() {
    let list = ARGON2_LIST
        .replace("argon2::Params", "rand09::rng")
        .replace("package = \"argon2\"", "package = \"rand09\"");
    let repository = ready("renamed", &list);
    repository.write("crates/member/clippy.toml", &member_file(&[]));
    let package = json!({"dependencies": [{"name": "rand", "rename": "rand09"}]});
    let directory = std::fs::canonicalize(repository.0.join("crates/member")).unwrap();
    let members = [Member {
        name: "member",
        version: "0.0.0",
        package: &package,
        directory,
    }];
    let mut report = Report::default();
    let root = std::fs::canonicalize(&repository.0).unwrap();
    check_against(&root, &members, &[], &mut report).unwrap();
    let text: Vec<String> = report.violations.iter().map(|v| v.detail.clone()).collect();
    assert!(
        text.iter()
            .any(|p| p.contains("`rand09` is a Cargo rename key in member")),
        "{text:?}"
    );
}

#[test]
fn a_pinned_entry_of_a_package_without_a_pin_row_is_named() {
    let list = ARGON2_LIST.replace("source = \"s\"", "source = \"s\"\npinned = true");
    let repository = ready("nopin", &list);
    repository.write(
        "crates/member/clippy.toml",
        &member_file(&[("argon2::Params", "r")]),
    );
    let found = run(&repository);
    assert!(
        found
            .iter()
            .any(|p| p.contains("no row in the reviewed pin table")),
        "{found:?}"
    );
}

#[test]
fn a_malformed_list_is_one_violation_with_its_line() {
    let repository = ready("malformed", "[[ban]]\npath = \"argon2\"\n");
    let found = run(&repository);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("clippy-bans.toml:1"), "{found:?}");
}

#[test]
fn a_workspace_without_the_guard_tool_is_not_checked() {
    let repository = Repository::new("noguard");
    let package = json!({"dependencies": []});
    let members: [Member<'_>; 0] = [];
    let _ = &package;
    let mut report = Report::default();
    assert_eq!(
        check_against(&repository.0, &members, &[], &mut report).unwrap(),
        0
    );
    assert_eq!(report.violations, []);
}

#[test]
fn a_locked_version_off_the_pin_table_is_named() {
    let repository = ready("bump", ARGON2_LIST);
    repository.write(
        "crates/member/clippy.toml",
        &member_file(&[("argon2::Params", "r")]),
    );
    let package = json!({"dependencies": []});
    let directory = std::fs::canonicalize(repository.0.join("crates/member")).unwrap();
    let members = [Member {
        name: "member",
        version: "0.0.0",
        package: &package,
        directory,
    }];
    let pins = [PinRow {
        package: "argon2",
        versions: &["0.5.2"],
        source: PinSource::CratesIo,
    }];
    let mut report = Report::default();
    let root = std::fs::canonicalize(&repository.0).unwrap();
    check_against(&root, &members, &pins, &mut report).unwrap();
    let text: Vec<String> = report.violations.iter().map(|v| v.detail.clone()).collect();
    assert_eq!(text.len(), 1, "{text:?}");
    assert!(text[0].contains("`argon2` is locked at 0.5.3, but the reviewed pin is 0.5.2"));
}

#[test]
fn an_empty_list_is_a_violation_not_a_pass() {
    let repository = ready("empty", "# nothing\n");
    repository.write("crates/member/clippy.toml", &member_file(&[]));
    assert!(
        run(&repository)
            .iter()
            .any(|p| p.contains("holds no [[ban]] entry"))
    );
}
