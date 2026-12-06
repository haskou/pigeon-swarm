// SPDX-License-Identifier: AGPL-3.0-only
//! The clippy rows: the planted-use fixture reports every entry of the shared ban list exactly once,
//! and every row of `just clippy`, read from the recipe, reports no configuration warning that the
//! list does not excuse.

use crate::fixture::{
    Scratch, cargo_command, fixture_root, prepare, real_list, repository_root, run_clippy,
    tool_name,
};
use pigeon_guards::clippybans::{
    ExpectedUnreachable, Run, coverage_problems, read_clippy_json, stale_rows, unexpected_warnings,
};
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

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

/// Runs the clippy row `recipe_row` (its words after `cargo clippy`, `--locked` included) on the
/// repository and requires that it succeeds, that no configuration warning is outside `expected`,
/// and that every row of `must_warn` (a subset of `expected`) did warn (a stale row hides a future
/// warning of the same shape).
fn assert_no_configuration_problems(
    recipe_row: &[String],
    expected: &[ExpectedUnreachable],
    must_warn: &[ExpectedUnreachable],
) {
    let mut arguments = vec!["clippy"];
    arguments.extend(recipe_row.iter().map(String::as_str));
    arguments.push("--message-format=json");
    let output = cargo_command(&arguments, &repository_root())
        .output()
        .expect("cargo clippy can be started");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "clippy failed on the repository:\n{stderr}"
    );
    let run = read_clippy_json(&String::from_utf8_lossy(&output.stdout)).expect("clippy output");
    let unexpected = unexpected_warnings(&run.config_warnings, expected);
    assert!(
        unexpected.is_empty(),
        "unexpected clippy.toml warnings:\n{}",
        unexpected.join("\n")
    );
    let stale: Vec<String> = must_warn
        .iter()
        .flat_map(|row| {
            let stale = stale_rows(&run.config_warnings, std::slice::from_ref(row));
            if row.line == FOREIGN_ROW_LINE && !stale.is_empty() {
                vec![format!(
                    "row ({}, {}, {}) of FOREIGN_ROWS matched no warning: remove it",
                    row.member, row.unit, row.path
                )]
            } else {
                stale
            }
        })
        .collect();
    assert!(stale.is_empty(), "{}", stale.join("\n"));
}

/// The `line` of an [`ExpectedUnreachable`] built from [`FOREIGN_ROWS`]: the row is in
/// this file, not in the list, so [`assert_no_configuration_problems`] words its stale message itself.
const FOREIGN_ROW_LINE: usize = 0;

/// The paths of the rows of `just clippy` that its `clippy.toml` names and that these rows cannot
/// reach, because the item does not exist on their target. The rows are found by their package and
/// their target, read from the recipe (a dev row and a release row of one target share an entry): the
/// table holds no copy of a row.
struct ForeignRow {
    /// `-p <package>` of the row.
    package: &'static str,
    /// `--target <triple>` of the row.
    target: &'static str,
    /// (unit, path, why) clippy may report as unreachable on this row, besides the list rows.
    unreachable: &'static [(&'static str, &'static str, &'static str)],
}

/// The rows that report such paths. The paths named here are reachable on the host
/// workspace row, where the first test above holds their spelling.
const FOREIGN_ROWS: [ForeignRow; 5] = [
    ForeignRow {
        package: "pigeon-platform",
        target: "wasm32-unknown-unknown",
        unreachable: &[
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::symlink",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::chown",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::lchown",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::fchown",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "libc::getrandom",
                "`libc` has no `getrandom` on this target",
            ),
            (
                "lib:pigeon_platform",
                "libc::getentropy",
                "`libc` has no `getentropy` on this target",
            ),
        ],
    },
    ForeignRow {
        package: "pigeon-platform",
        target: "x86_64-pc-windows-msvc",
        unreachable: &[
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::symlink",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::chown",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::lchown",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "std::os::unix::fs::fchown",
                "no `std::os::unix` on this target",
            ),
            (
                "lib:pigeon_platform",
                "getrandom::SysRng",
                "`getrandom` has no `SysRng` on this target",
            ),
            (
                "test:factor_source_seal_ui",
                "std::os::unix::fs::symlink",
                "no `std::os::unix` on this target (the integration test loads `std` too)",
            ),
            (
                "test:factor_source_seal_ui",
                "std::os::unix::fs::chown",
                "no `std::os::unix` on this target (the integration test loads `std` too)",
            ),
            (
                "test:factor_source_seal_ui",
                "std::os::unix::fs::lchown",
                "no `std::os::unix` on this target (the integration test loads `std` too)",
            ),
            (
                "test:factor_source_seal_ui",
                "std::os::unix::fs::fchown",
                "no `std::os::unix` on this target (the integration test loads `std` too)",
            ),
        ],
    },
    ForeignRow {
        package: "pigeon-platform",
        target: "aarch64-apple-darwin",
        unreachable: &[
            (
                "lib:pigeon_platform",
                "rustix::net::sockopt::socket_peercred",
                "rustix has no peer credential read on this target",
            ),
            (
                "lib:pigeon_platform",
                "rustix::net::sockopt::set_socket_passcred",
                "rustix has no `SO_PASSCRED` switch on this target",
            ),
            (
                "lib:pigeon_platform",
                "rustix::net::recvmsg",
                "rustix has no `recvmsg` on this target",
            ),
            (
                "lib:pigeon_platform",
                "rustix::fs::openat2",
                "rustix has no `openat2` on this target",
            ),
            (
                "lib:pigeon_platform",
                "rustix::fs::mknodat",
                "rustix has no `mknodat` on this target",
            ),
            (
                "lib:pigeon_platform",
                "rustix::fs::mkfifoat",
                "rustix has no `mkfifoat` on this target",
            ),
            (
                "lib:pigeon_platform",
                "getrandom::SysRng",
                "`getrandom` has no `SysRng` on this target",
            ),
            (
                "lib:pigeon_platform",
                "libc::getrandom",
                "`libc` has no `getrandom` on this target",
            ),
            (
                "test:factor_source_seal_ui",
                "libc::getrandom",
                "`libc` has no `getrandom` on this target (the integration test loads `libc` too)",
            ),
        ],
    },
    ForeignRow {
        package: "pigeon-win32",
        target: "x86_64-pc-windows-msvc",
        unreachable: &[(
            "lib:pigeon_win32",
            "getrandom::SysRng",
            "`getrandom` has no `SysRng` on this target",
        )],
    },
    ForeignRow {
        package: "pigeon-darwin",
        target: "aarch64-apple-darwin",
        unreachable: &[
            (
                "lib:pigeon_darwin",
                "getrandom::SysRng",
                "`getrandom` has no `SysRng` on this target",
            ),
            (
                "lib:pigeon_darwin",
                "libc::getrandom",
                "`libc` has no `getrandom` on this target",
            ),
            (
                "lib:pigeon_darwin",
                "rustix::rand::getrandom",
                "the leaf has no `rustix`; the entry stays so that no later dependency adds one unseen",
            ),
        ],
    },
];

/// The rows of the `clippy` recipe, read from `just --show`: the words of each row after `cargo`
/// and the tool name, up to the `--` that starts the arguments of clippy itself, in recipe order.
/// The recipe is the only place the rows are written; `assert_clippy_rows_listed` of
/// `tools/dev/clippy-rows-selftest.sh` compares it with the reviewed `CLIPPY_ROWS`.
fn recipe_rows() -> Vec<Vec<String>> {
    let output = Command::new("just")
        .args(["--show", &tool_name()])
        .current_dir(repository_root())
        .output()
        .expect("just can be started");
    assert!(
        output.status.success(),
        "just --show failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let recipe = String::from_utf8(output.stdout).expect("the recipe is UTF-8");
    let rows: Vec<Vec<String>> = recipe
        .lines()
        .filter(|line| line.starts_with("    cargo "))
        .map(|line| {
            line.split_whitespace()
                .skip(2)
                .take_while(|word| *word != "--")
                .map(str::to_owned)
                .collect()
        })
        .collect();
    assert!(!rows.is_empty(), "the recipe has no cargo row");
    rows
}

/// The word after `flag` in `row`.
fn value_of<'a>(row: &'a [String], flag: &str) -> Option<&'a str> {
    let at = row.iter().position(|word| word == flag)?;
    row.get(at + 1).map(String::as_str)
}

/// True when `foreign` is the table entry of `row`: the same package and the same target.
fn is_row_of(foreign: &ForeignRow, row: &[String]) -> bool {
    value_of(row, "-p") == Some(foreign.package)
        && value_of(row, "--target") == Some(foreign.target)
}

/// The entries of `table` that are the entry of no row of `rows`, one line each. Such an entry is
/// stale: its paths would excuse a warning of no row.
fn foreign_row_problems(table: &[ForeignRow], rows: &[Vec<String>]) -> Vec<String> {
    table
        .iter()
        .filter_map(|foreign| {
            let matching = rows.iter().filter(|row| is_row_of(foreign, row)).count();
            (matching == 0).then(|| {
                format!(
                    "FOREIGN_ROWS names ({}, {}) and the recipe has no such row: fix the table",
                    foreign.package, foreign.target
                )
            })
        })
        .collect()
}

#[test]
fn the_real_workspace_has_no_unexpected_configuration_warning() {
    let list = real_list().unreachable;
    let rows = recipe_rows();
    let workspace: Vec<&Vec<String>> = rows
        .iter()
        .filter(|row| row.iter().any(|word| word == "--workspace"))
        .collect();
    assert_eq!(
        workspace.len(),
        2,
        "the recipe has a dev and a release workspace row"
    );
    for row in workspace {
        assert_no_configuration_problems(row, &list, &list);
    }
}

#[test]
fn every_recipe_row_has_no_unexpected_configuration_warning() {
    let list = real_list().unreachable;
    let rows = recipe_rows();
    let stale = foreign_row_problems(&FOREIGN_ROWS, &rows);
    assert!(stale.is_empty(), "{}", stale.join("\n"));
    for row in rows.iter().filter(|row| value_of(row, "-p").is_some()) {
        let package = value_of(row, "-p").expect("a package row");
        let own: Vec<ExpectedUnreachable> = FOREIGN_ROWS
            .iter()
            .filter(|foreign| is_row_of(foreign, row))
            .flat_map(|foreign| foreign.unreachable)
            .map(|(unit, path, reason)| ExpectedUnreachable {
                member: package.to_owned(),
                unit: (*unit).to_owned(),
                path: (*path).to_owned(),
                reason: (*reason).to_owned(),
                line: FOREIGN_ROW_LINE,
            })
            .collect();
        let expected: Vec<ExpectedUnreachable> =
            list.iter().cloned().chain(own.iter().cloned()).collect();
        println!("row {row:?}");
        assert_no_configuration_problems(row, &expected, &own);
    }
}

#[test]
fn a_table_entry_that_matches_no_recipe_row_is_named() {
    let rows = recipe_rows();
    assert_eq!(
        foreign_row_problems(&FOREIGN_ROWS, &rows),
        Vec::<String>::new()
    );
    let without_windows: Vec<Vec<String>> = rows
        .iter()
        .filter(|row| {
            value_of(row, "-p") != Some("pigeon-platform")
                || value_of(row, "--target") != Some("x86_64-pc-windows-msvc")
        })
        .cloned()
        .collect();
    let problems = foreign_row_problems(&FOREIGN_ROWS, &without_windows);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("x86_64-pc-windows-msvc"),
        "{problems:?}"
    );
}

#[test]
fn a_target_with_a_dev_row_and_a_release_row_keeps_its_entry_until_both_rows_are_gone() {
    let rows = recipe_rows();
    let wasm_rows = |rows: &[Vec<String>]| {
        rows.iter()
            .filter(|row| value_of(row, "--target") == Some("wasm32-unknown-unknown"))
            .count()
    };
    assert_eq!(
        wasm_rows(&rows),
        2,
        "the recipe has a dev and a release wasm row"
    );
    let release_only: Vec<Vec<String>> = rows
        .iter()
        .filter(|row| {
            value_of(row, "--target") != Some("wasm32-unknown-unknown")
                || row.iter().any(|word| word == "--release")
        })
        .cloned()
        .collect();
    assert_eq!(
        foreign_row_problems(&FOREIGN_ROWS, &release_only),
        Vec::<String>::new()
    );
    let neither: Vec<Vec<String>> = rows
        .iter()
        .filter(|row| value_of(row, "--target") != Some("wasm32-unknown-unknown"))
        .cloned()
        .collect();
    let problems = foreign_row_problems(&FOREIGN_ROWS, &neither);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains("wasm32-unknown-unknown"),
        "{problems:?}"
    );
}
