// SPDX-License-Identifier: AGPL-3.0-only
use super::{ConfigWarning, Hit, coverage_problems, read, stale_rows, unexpected_warnings};
use crate::clippybans::list::{ExpectedUnreachable, Lint};
use serde_json::json;

fn message_line(
    package_id: &str,
    target: (&str, &str),
    text: &str,
    file: &str,
    line: u64,
) -> String {
    json!({
        "reason": "compiler-message",
        "package_id": package_id,
        "target": {"kind": [target.0], "name": target.1},
        "message": {
            "message": text,
            "level": "warning",
            "spans": [{"file_name": file, "line_start": line, "column_start": 13, "is_primary": true}],
        },
    })
    .to_string()
}

fn hit_line(path: &str, line: u64) -> String {
    message_line(
        "path+file:///w/bans#bans@0.0.0",
        ("lib", "bans"),
        &format!("use of a disallowed method `{path}`"),
        "src/lib.rs",
        line,
    )
}

fn unreachable_line(package_id: &str, target: (&str, &str), path: &str) -> String {
    message_line(
        package_id,
        target,
        &format!("`{path}` does not refer to a reachable function"),
        "/w/crates/net/clippy.toml",
        6,
    )
}

fn row(member: &str, unit: &str, path: &str) -> ExpectedUnreachable {
    ExpectedUnreachable {
        member: member.into(),
        unit: unit.into(),
        path: path.into(),
        reason: "the unit loads another version".into(),
        line: 9,
    }
}

#[test]
fn a_method_and_a_type_hit_are_read_with_the_configured_path() {
    let text = [
        hit_line("rand::rng", 7),
        message_line(
            "path+file:///w/bans#bans@0.0.0",
            ("lib", "bans"),
            "use of a disallowed type `argon2::Params`",
            "src/lib.rs",
            9,
        ),
    ]
    .join("\n");
    let run = read(&text).unwrap();
    let seen: Vec<(Lint, &str, usize)> = run
        .hits
        .iter()
        .map(|hit| (hit.lint, hit.path.as_str(), hit.line))
        .collect();
    assert_eq!(
        seen,
        [
            (Lint::Methods, "rand::rng", 7),
            (Lint::Types, "argon2::Params", 9)
        ]
    );
    assert_eq!(run.hits[0].package, "bans");
    assert_eq!(run.hits[0].unit, "lib:bans");
}

#[test]
fn the_same_hit_from_two_units_counts_once() {
    let text = format!("{}\n{}", hit_line("rand::rng", 7), hit_line("rand::rng", 7));
    assert_eq!(read(&text).unwrap().hits.len(), 1);
}

#[test]
fn lines_that_are_not_json_and_other_reasons_are_skipped() {
    let text = format!(
        "   Compiling x\n{{\"reason\":\"compiler-artifact\"}}\n{}\nnot json",
        hit_line("rand::rng", 7)
    );
    assert_eq!(read(&text).unwrap().hits.len(), 1);
}

#[test]
fn a_compiler_message_without_a_target_is_an_error() {
    let text = r#"{"reason":"compiler-message","package_id":"path+file:///w/x#0.0.0","message":{"message":"m","spans":[]}}"#;
    assert!(read(text).is_err());
}

#[test]
fn a_hit_without_a_span_is_an_error_not_a_pass() {
    let text = json!({
        "reason": "compiler-message",
        "package_id": "path+file:///w/x#0.0.0",
        "target": {"kind": ["lib"], "name": "x"},
        "message": {"message": "use of a disallowed method `a::b`", "spans": []},
    })
    .to_string();
    assert!(read(&text).is_err());
}

#[test]
fn the_package_is_read_from_both_package_id_forms() {
    let named = unreachable_line(
        "path+file:///w/crates/net#pigeon-net@0.0.0",
        ("lib", "pigeon_net"),
        "a::b",
    );
    let by_directory = unreachable_line(
        "path+file:///w/crates/net#0.0.0",
        ("lib", "pigeon_net"),
        "a::b",
    );
    assert_eq!(
        read(&named).unwrap().config_warnings[0].package,
        "pigeon-net"
    );
    assert_eq!(
        read(&by_directory).unwrap().config_warnings[0].package,
        "net"
    );
}

#[test]
fn a_warning_on_clippy_toml_is_kept_with_its_path() {
    let text = unreachable_line(
        "path+file:///w/crates/net#pigeon-net@0.0.0",
        ("lib", "pigeon_net"),
        "a::b",
    );
    let run = read(&text).unwrap();
    let warning = &run.config_warnings[0];
    assert!(warning.is_unreachable_path());
    assert_eq!(warning.path.as_deref(), Some("a::b"));
    assert_eq!(warning.unit, "lib:pigeon_net");
    assert_eq!(run.hits, []);
}

#[test]
fn a_warning_elsewhere_is_not_a_configuration_warning() {
    let text = message_line(
        "path+file:///w/x#x@0.0.0",
        ("lib", "x"),
        "unused variable `a`",
        "src/lib.rs",
        3,
    );
    assert_eq!(read(&text).unwrap().config_warnings, []);
}

fn warning(package: &str, unit: &str, path: &str, message: &str) -> ConfigWarning {
    ConfigWarning {
        package: package.into(),
        unit: unit.into(),
        path: Some(path.into()),
        message: message.into(),
    }
}

const UNREACHABLE: &str = "`a::b` does not refer to a reachable function";

#[test]
fn an_unreachable_warning_without_a_row_fails() {
    let found = [warning("pigeon-net", "lib:pigeon_net", "a::b", UNREACHABLE)];
    let problems = unexpected_warnings(&found, &[]);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("pigeon-net") && problems[0].contains("does not refer"));
}

#[test]
fn a_row_excuses_exactly_its_member_unit_and_path() {
    let rows = [row("pigeon-net", "lib:pigeon_net", "a::b")];
    let excused = [warning("pigeon-net", "lib:pigeon_net", "a::b", UNREACHABLE)];
    assert_eq!(unexpected_warnings(&excused, &rows), Vec::<String>::new());
    for other in [
        warning("pigeon-node", "lib:pigeon_net", "a::b", UNREACHABLE),
        warning("pigeon-net", "test:linking", "a::b", UNREACHABLE),
        warning("pigeon-net", "lib:pigeon_net", "a::c", UNREACHABLE),
    ] {
        assert_eq!(unexpected_warnings(&[other], &rows).len(), 1);
    }
}

#[test]
fn another_warning_on_clippy_toml_is_never_excused() {
    let rows = [row("pigeon-net", "lib:pigeon_net", "a::b")];
    let unknown = [warning(
        "pigeon-net",
        "lib:pigeon_net",
        "a::b",
        "unknown field `msrvv`",
    )];
    assert_eq!(unexpected_warnings(&unknown, &rows).len(), 1);
}

#[test]
fn a_row_that_matches_no_warning_is_stale() {
    let rows = [row("pigeon-net", "lib:pigeon_net", "a::b")];
    assert_eq!(stale_rows(&[], &rows).len(), 1);
    let found = [warning("pigeon-net", "lib:pigeon_net", "a::b", UNREACHABLE)];
    assert_eq!(stale_rows(&found, &rows), Vec::<String>::new());
}

fn hit(path: &str, line: usize) -> Hit {
    Hit {
        package: "bans".into(),
        unit: "lib:bans".into(),
        file: "src/lib.rs".into(),
        line,
        column: 1,
        lint: Lint::Methods,
        path: path.into(),
    }
}

#[test]
fn one_hit_per_entry_is_clean() {
    let hits = [hit("a::b", 1), hit("a::c", 2)];
    assert_eq!(
        coverage_problems(["a::b", "a::c"], &hits, |_| true),
        Vec::<String>::new()
    );
}

#[test]
fn an_entry_without_a_hit_is_a_problem() {
    let problems = coverage_problems(["a::b", "a::c"], &[hit("a::b", 1)], |_| true);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("`a::c` was not reported"));
}

#[test]
fn an_entry_hit_twice_is_a_problem_naming_both_places() {
    let hits = [hit("a::b", 1), hit("a::b", 5)];
    let problems = coverage_problems(["a::b"], &hits, |_| true);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("2 times") && problems[0].contains("src/lib.rs:5"));
}

#[test]
fn a_hit_on_a_path_that_is_not_an_entry_is_a_problem() {
    let problems = coverage_problems(["a::b"], &[hit("a::b", 1), hit("x::y", 2)], |_| true);
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains("`x::y`"));
}

#[test]
fn the_scope_selects_which_hits_count() {
    let mut other = hit("a::b", 9);
    other.package = "elsewhere".into();
    let hits = [hit("a::b", 1), other];
    assert_eq!(
        coverage_problems(["a::b"], &hits, |h| h.package == "bans"),
        Vec::<String>::new()
    );
}
