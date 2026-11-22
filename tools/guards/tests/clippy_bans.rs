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
//! - `every_recipe_row_has_no_unexpected_configuration_warning` (PS-1419): the same check on
//!   every other row of `just clippy` (host `-p` rows with and without `--release`, and the
//!   rows that compile for another target: wasm32, windows-msvc, darwin), where `-D warnings`
//!   does not turn the warning into a failure and the workspace row above never sees them.
//!   Each row runs with exactly its own flags (`row_arguments`). A path that is unreachable
//!   only on one row is listed in `RECIPE_ROWS`, named exactly; any other warning, and any
//!   listed path that no longer warns, fails. A misspelling of such a path stays red on the
//!   workspace row above.
//! - `every_member_configuration_path_names_a_known_crate` (PS-1419): clippy is silent on a path
//!   whose first segment is no crate, so the first segment of every path of every member file must
//!   be `std`, `core`, `alloc` or the library target of a package of `cargo metadata` (the whole
//!   locked graph, not the member closure: a forward ban may name a crate not yet a dependency).
//! - `the_table_equals_the_rows_of_the_recipe`: `RECIPE_ROWS` equals all nine rows of `just --show`
//!   of the recipe (package or workspace, target, `--release`, `--all-targets`, `--no-deps`),
//!   both ways; the `a_*_drift` tests plant an added, a dropped and a re-flagged row, and the
//!   `a_planted_*` tests plant every spelling the row reader refuses (`read_recipe_line`).
//! - `the_repository_satisfies_the_clippy_ban_rule`: `Rule::ClippyBans` on the
//!   repository (member files, pin table, list against `Cargo.lock`).
//! - `each_file_ban_fires_exactly_once_in_the_fixture` and
//!   `every_spelling_of_a_file_mutator_is_reported` (PS-868): the hand-written
//!   block of file bans in `crates/sdk/<member configuration>` against the fixture
//!   member `file-bans`, whose stubs of `pigeon_platform` and `pigeon_store` hold
//!   the item paths of the block. Whether the paths resolve in the real crates is
//!   held by the real-workspace test above and by the mutation control M10 of the
//!   card. No string literal of this file names the tool: the member
//!   configuration file name is taken from `LIST_PATH` (the literals that name it
//!   are pinned by `REVIEWED_ATOM_STRINGS`, `src/clippycfg/atomstrings.rs`).
//! - `every_sdk_clock_row_fires_on_its_planted_use` (PS-765, SL-HOLD-PS765 H3,
//!   cases 10 to 26): the clock rows of the sdk member configuration (the entries whose
//!   reason starts with the clock rule prefix, `SuspendCountingClock::start` apart),
//!   read verbatim, against the fixture member `sdk-clock`, which names the real
//!   `tokio`, `time`, `async-io` and `web-time`. Each file of `src/shapes` must report
//!   the paths of `sdk-clock-shapes.txt`, and the paths of that file must be the rows,
//!   both directions. `SuspendCountingClock::start` has no plant: its three `expect`
//!   sites are its control (an unfulfilled `expect` fails clippy under `-D warnings`).
//! - `every_new_device_row_fires_exactly_once_on_its_planted_use` and
//!   `the_new_device_crate_has_no_pinned_suppression_row` (PS-778, ADR 0004 section 12): every
//!   entry below the marker of the member configuration of `crates/new-device`, the `std` file-system
//!   and process surface, `pigeon_crypto::seed::Seed` (the seed stays in the sdk) and
//!   `ExportedSessionRecord::from_stored_bytes` (PS-881, stored bytes get no send-ready provenance) the crate may
//!   never name, read verbatim, against the fixture member `new-device`. The rows and `new-device-planted.txt` must be the same set (a deleted row fails),
//!   and each row is reported exactly once; the suppression table has no row for the crate, so no
//!   `expect` of a disallowed item can excuse a use there.
//! - `every_platform_file_row_fires_exactly_once_on_its_planted_use` and
//!   `every_store_file_row_fires_exactly_once_on_its_planted_use` (PS-1319, spec section 3.15.7):
//!   the `PS-1319 file bans` block of the member configuration of `crates/platform` and of
//!   `crates/store` (the file mutators that only the durability barrier of `pigeon-platform` and its
//!   named sites may call, and `std::process::Command::new`; in `crates/platform` also the raw
//!   `rustix::fs` calls, in `crates/store` also the `rusqlite` openers and `set_limit`), read
//!   verbatim between its marker lines, each entry an own method entry below the crate marker,
//!   against the fixture members `platform-file-bans` (with the stub `deps/rustix`) and
//!   `store-file-bans` (with the stub `deps/rusqlite`). The rows and `<member>-planted.txt` must be the same set
//!   both ways, and each row is reported exactly once. The allowed sites are reviewed `expect`s of
//!   `suppression-sites.txt`, their own control.
//! - `the_seed_rows_read_the_same_in_core_sdk_and_new_device` and
//!   `every_seed_row_fires_exactly_once_on_its_planted_use` (PS-766): the two parsers of a seed
//!   and `Account::seed` are banned in `pigeon-core`, `pigeon-sdk` and the new-device crate with
//!   the same rows; the rows of the three files are byte-equal, and the rows of `crates/core`
//!   are reported exactly once each on the fixture member `seed-bans`. The pinned sites are in
//!   `suppression-sites.txt`; `new-device-planted.txt` holds the three plants of the new-device
//!   copy.
//! - `every_member_holds_the_attempt_bans_right_after_the_file_bans` and
//!   `a_misplaced_or_diverging_attempt_block_is_refused` (PS-967, SL-HOLD-PS967
//!   8/6): the block of attempt bans opens on the line right after the PS-868
//!   block in the seven member files that hold both, is byte-equal in all of
//!   them, and names no path twice; each refusal is shown on planted text. The
//!   two file-ban tests above read the union of both blocks.
//!
//! Mutation controls (producer-run): one `[[ban]]` removed from the list fails
//! the first test (list, `planted.txt` and hits differ); a bumped row of
//! `REVIEWED_PINS` fails the last; an alias or a rename-key entry added to the
//! list fails the first (alias: no hit) or the parser (rename key).

use pigeon_guards::clippybans::{
    ARRAY_KEYS, BanList, ExpectedUnreachable, LIST_PATH, Lint, Run, coverage_problems,
    entries_reaching, locked_closure, parse_config, parse_list, read_clippy_json, render_array,
    stale_rows, unexpected_warnings,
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
const MEMBERS: [&str; 9] = [
    "bans",
    "build-script",
    "never-spelled",
    "file-bans",
    "sdk-clock",
    "new-device",
    "seed-bans",
    "platform-file-bans",
    "store-file-bans",
];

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

/// Runs the clippy row `extra_arguments` on the repository and requires that it succeeds,
/// that no configuration warning is outside `expected`, and that every row of `must_warn`
/// (a subset of `expected`) did warn (a stale row hides a future warning of the same shape).
fn assert_no_configuration_problems(
    extra_arguments: &[&str],
    expected: &[ExpectedUnreachable],
    must_warn: &[ExpectedUnreachable],
) {
    let mut arguments = vec!["clippy"];
    arguments.extend_from_slice(extra_arguments);
    arguments.extend(["--locked", "--message-format=json"]);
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
                    "row ({}, {}, {}) of RECIPE_ROWS matched no warning: remove it",
                    row.member, row.unit, row.path
                )]
            } else {
                stale
            }
        })
        .collect();
    assert!(stale.is_empty(), "{}", stale.join("\n"));
}

#[test]
fn the_real_workspace_has_no_unexpected_configuration_warning() {
    let list = real_list().unreachable;
    let workspace: Vec<&RecipeTableRow> = RECIPE_ROWS
        .iter()
        .filter(|row| row.package.is_none())
        .collect();
    assert_eq!(workspace.len(), 1, "the recipe has one workspace row");
    assert_no_configuration_problems(&row_arguments(workspace[0]), &list, &list);
}

/// The `line` of an [`ExpectedUnreachable`] built from [`RECIPE_ROWS`]: the row is in
/// this file, not in the list, so [`assert_no_configuration_problems`] words its stale message itself.
const FOREIGN_ROW_LINE: usize = 0;

/// One row of the `just clippy` recipe: what it selects and builds, and the paths its
/// `clippy.toml` names that this row alone cannot reach. The table has one entry per row of
/// the recipe and [`recipe_table_drift`] compares them both ways.
struct RecipeTableRow {
    /// `-p <package>`; `None` is `--workspace`.
    package: Option<&'static str>,
    /// `--target <triple>`.
    target: Option<&'static str>,
    /// `--release` is part of the row of the justfile.
    release: bool,
    /// `--all-targets` is part of the row of the justfile.
    all_targets: bool,
    /// `--no-deps` is part of the row of the justfile.
    no_deps: bool,
    /// (unit, path, why) clippy may report as unreachable on this row, besides the list rows.
    unreachable: &'static [(&'static str, &'static str, &'static str)],
}

const fn row(
    package: Option<&'static str>,
    target: Option<&'static str>,
    release: bool,
    all_targets: bool,
    no_deps: bool,
) -> RecipeTableRow {
    RecipeTableRow {
        package,
        target,
        release,
        all_targets,
        no_deps,
        unreachable: &[],
    }
}

/// The rows of `just clippy`, in its order. The paths named here are reachable on the host
/// workspace row, where the first test above holds their spelling.
const RECIPE_ROWS: [RecipeTableRow; 9] = [
    row(None, None, false, true, false),
    RecipeTableRow {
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
        ],
        ..row(
            Some("pigeon-platform"),
            Some("wasm32-unknown-unknown"),
            false,
            false,
            true,
        )
    },
    row(Some("pigeon-node"), None, false, false, false),
    row(Some("pigeon-cli"), None, false, false, false),
    row(Some("pigeon-node"), None, true, false, false),
    row(Some("pigeon-cli"), None, true, false, false),
    RecipeTableRow {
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
        ..row(
            Some("pigeon-platform"),
            Some("x86_64-pc-windows-msvc"),
            false,
            true,
            true,
        )
    },
    RecipeTableRow {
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
        ],
        ..row(
            Some("pigeon-platform"),
            Some("aarch64-apple-darwin"),
            false,
            true,
            true,
        )
    },
    row(
        Some("pigeon-win32"),
        Some("x86_64-pc-windows-msvc"),
        false,
        true,
        false,
    ),
];

/// The words of one row after `cargo <tool>`, with exactly the flags of the row.
fn row_arguments(row: &RecipeTableRow) -> Vec<&'static str> {
    let mut arguments = match row.package {
        Some(package) => vec!["-p", package],
        None => vec!["--workspace"],
    };
    if let Some(target) = row.target {
        arguments.extend(["--target", target]);
    }
    for (flag, set) in [
        ("--release", row.release),
        ("--all-targets", row.all_targets),
        ("--no-deps", row.no_deps),
    ] {
        if set {
            arguments.push(flag);
        }
    }
    arguments
}

#[test]
fn every_recipe_row_has_no_unexpected_configuration_warning() {
    let list = real_list().unreachable;
    for row in RECIPE_ROWS.iter().filter(|row| row.package.is_some()) {
        let own: Vec<ExpectedUnreachable> = row
            .unreachable
            .iter()
            .map(|(unit, path, reason)| ExpectedUnreachable {
                member: row.package.expect("a package row").to_owned(),
                unit: (*unit).to_owned(),
                path: (*path).to_owned(),
                reason: (*reason).to_owned(),
                line: FOREIGN_ROW_LINE,
            })
            .collect();
        let expected: Vec<ExpectedUnreachable> =
            list.iter().cloned().chain(own.iter().cloned()).collect();
        println!("row {:?}", row_arguments(row));
        assert_no_configuration_problems(&row_arguments(row), &expected, &own);
    }
}

/// The row of `just <tool>` that the table must equal, both ways: package (`None` is `--workspace`),
/// target, and whether the row passes `--release`, `--all-targets` and `--no-deps`.
type RecipeRow = (Option<String>, Option<String>, bool, bool, bool);

/// Why a row of the recipe is not read. Every refusal names the row (trimmed).
#[derive(Debug, PartialEq, Eq)]
enum RecipeRefusal {
    /// The row does not start with `cargo <tool>` (a word before it, such as an environment assignment).
    Start { row: String },
    /// A word the grammar does not have.
    Unknown { row: String, word: String },
    /// A word, or a second way to select packages, that appears twice.
    Repeated { row: String, word: String },
    /// `-p` or `--target` with no value, or with a flag as its value.
    NoValue { row: String, flag: String },
    /// A required word is absent.
    Missing { row: String, word: &'static str },
    /// The row does not end with `-- -D warnings`.
    Tail { row: String },
}

/// What one accepted row says.
struct RecipeLine {
    package: Option<String>,
    target: Option<String>,
    release: bool,
    all_targets: bool,
    no_deps: bool,
}

/// Reads one row of the recipe with the only grammar the recipe uses, and refuses everything else:
///
/// ```text
/// row       := "cargo" <tool> selection [target] flags... "--" "-D" "warnings"
/// selection := "-p" <package> | "--workspace"          (exactly one)
/// target    := "--target" <triple>                     (needs "-p")
/// flags     := "--locked" (required) | "--release" | "--all-targets" | "--no-deps"
///              (each at most once, any order)
/// ```
///
/// `<package>` and `<triple>` are one word that does not start with `-`. There is no skip: a word
/// outside this grammar, an environment prefix, a repeat or a missing word is a refusal.
fn read_recipe_line(line: &str) -> Result<RecipeLine, RecipeRefusal> {
    let row = line.trim();
    let words: Vec<&str> = row.split_whitespace().collect();
    let Some(middle) = words
        .len()
        .checked_sub(3)
        .filter(|&at| words[at..] == ["--", "-D", "warnings"])
        .map(|at| &words[..at])
    else {
        return Err(RecipeRefusal::Tail {
            row: row.to_owned(),
        });
    };
    let tool = tool_name();
    if middle.len() < 2 || middle[0] != "cargo" || middle[1] != tool {
        return Err(RecipeRefusal::Start {
            row: row.to_owned(),
        });
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let (mut package, mut target) = (None, None);
    let mut rest = middle[2..].iter().copied();
    while let Some(word) = rest.next() {
        let key = if word == "--workspace" { "-p" } else { word };
        if ![
            "-p",
            "--workspace",
            "--target",
            "--locked",
            "--release",
            "--all-targets",
            "--no-deps",
        ]
        .contains(&word)
        {
            return Err(RecipeRefusal::Unknown {
                row: row.to_owned(),
                word: word.to_owned(),
            });
        }
        if !seen.insert(key) {
            return Err(RecipeRefusal::Repeated {
                row: row.to_owned(),
                word: word.to_owned(),
            });
        }
        if word == "-p" || word == "--target" {
            let Some(value) = rest.next().filter(|value| !value.starts_with('-')) else {
                return Err(RecipeRefusal::NoValue {
                    row: row.to_owned(),
                    flag: word.to_owned(),
                });
            };
            if word == "-p" {
                package = Some(value.to_owned());
            } else {
                target = Some(value.to_owned());
            }
        }
    }
    if !seen.contains("-p") {
        return Err(RecipeRefusal::Missing {
            row: row.to_owned(),
            word: "-p or --workspace",
        });
    }
    if target.is_some() && package.is_none() {
        return Err(RecipeRefusal::Missing {
            row: row.to_owned(),
            word: "-p",
        });
    }
    if !seen.contains("--locked") {
        return Err(RecipeRefusal::Missing {
            row: row.to_owned(),
            word: "--locked",
        });
    }
    Ok(RecipeLine {
        package,
        target,
        release: seen.contains("--release"),
        all_targets: seen.contains("--all-targets"),
        no_deps: seen.contains("--no-deps"),
    })
}

/// Every row of `recipe` (the text of `just --show`). Every row of the recipe body must be read by
/// [`read_recipe_line`]; the first one that is not is the refusal.
fn rows_of_recipe(recipe: &str) -> Result<BTreeSet<RecipeRow>, RecipeRefusal> {
    let mut rows = BTreeSet::new();
    for line in recipe.lines().filter(|line| line.starts_with("    ")) {
        let read = read_recipe_line(line)?;
        rows.insert((
            read.package,
            read.target,
            read.release,
            read.all_targets,
            read.no_deps,
        ));
    }
    Ok(rows)
}

/// The differences between the table and the rows of `recipe`, in both directions.
fn recipe_table_drift(recipe: &str, table: &[RecipeTableRow]) -> Vec<String> {
    let from_recipe = match rows_of_recipe(recipe) {
        Ok(rows) => rows,
        Err(refusal) => return vec![format!("{refusal:?}")],
    };
    let from_table: BTreeSet<RecipeRow> = table
        .iter()
        .map(|row| {
            (
                row.package.map(str::to_owned),
                row.target.map(str::to_owned),
                row.release,
                row.all_targets,
                row.no_deps,
            )
        })
        .collect();
    let mut problems: Vec<String> = from_recipe
        .difference(&from_table)
        .map(|row| format!("the recipe has a row the table lacks: {row:?}"))
        .collect();
    problems.extend(
        from_table
            .difference(&from_recipe)
            .map(|row| format!("the table has a row the recipe lacks: {row:?}")),
    );
    problems
}

fn recipe_text() -> String {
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
    String::from_utf8(output.stdout).expect("the recipe is UTF-8")
}

#[test]
fn the_table_equals_the_rows_of_the_recipe() {
    let drift = recipe_table_drift(&recipe_text(), &RECIPE_ROWS);
    assert!(drift.is_empty(), "{}", drift.join("\n"));
}

/// The drift between [`RECIPE_ROWS`] and the real recipe after `edit` changed its text.
fn drift_after(edit: impl FnOnce(&str) -> String) -> Vec<String> {
    recipe_table_drift(&edit(&recipe_text()), &RECIPE_ROWS)
}

/// A planted recipe line: `cargo <tool>` and `rest`.
fn planted_line(rest: &str) -> String {
    format!("    cargo {} {rest}\n", tool_name())
}

/// The recipe without the lines that hold `needle`.
fn without_lines(recipe: &str, needle: &str) -> String {
    let kept: Vec<&str> = recipe
        .lines()
        .filter(|line| !line.contains(needle))
        .collect();
    kept.join("\n")
}

const DARWIN_TAIL: &str =
    "--target aarch64-apple-darwin --all-targets --locked --no-deps -- -D warnings";

#[test]
fn a_row_added_to_or_missing_from_the_recipe_is_drift() {
    let added = drift_after(|recipe| {
        format!(
            "{recipe}{}",
            planted_line(
                "-p pigeon-platform --target aarch64-pc-windows-msvc --locked --no-deps -- -D warnings"
            )
        )
    });
    assert_eq!(
        added,
        [
            r#"the recipe has a row the table lacks: (Some("pigeon-platform"), Some("aarch64-pc-windows-msvc"), false, false, true)"#
        ]
    );
    let dropped = drift_after(|recipe| without_lines(recipe, "aarch64-apple-darwin"));
    assert_eq!(
        dropped,
        [
            r#"the table has a row the recipe lacks: (Some("pigeon-platform"), Some("aarch64-apple-darwin"), false, true, true)"#
        ]
    );
    let all_targets_dropped = drift_after(|recipe| recipe.replace(" --all-targets", ""));
    assert_eq!(
        all_targets_dropped.len(),
        8,
        "the workspace, Windows, macOS and win32 rows lose the flag: one row each side per row"
    );
    let no_deps_dropped = drift_after(|recipe| recipe.replace(" --no-deps", ""));
    assert_eq!(
        no_deps_dropped.len(),
        6,
        "three platform rows lose the flag: one row each side per row"
    );
}

#[test]
fn a_release_darwin_row_next_to_or_instead_of_the_debug_one_is_drift() {
    let beside = drift_after(|recipe| {
        format!(
            "{recipe}{}",
            planted_line(&format!("-p pigeon-platform --release {DARWIN_TAIL}"))
        )
    });
    assert_eq!(
        beside,
        [
            r#"the recipe has a row the table lacks: (Some("pigeon-platform"), Some("aarch64-apple-darwin"), true, true, true)"#
        ]
    );
    let instead = drift_after(|recipe| {
        recipe.replace(
            "--target aarch64-apple-darwin",
            "--target aarch64-apple-darwin --release",
        )
    });
    assert_eq!(instead.len(), 2, "{instead:?}");
}

#[test]
fn a_host_row_added_to_or_dropped_from_the_recipe_is_drift() {
    let added = drift_after(|recipe| {
        format!(
            "{recipe}{}",
            planted_line("-p pigeon-store --locked -- -D warnings")
        )
    });
    assert_eq!(
        added,
        [
            r#"the recipe has a row the table lacks: (Some("pigeon-store"), None, false, false, false)"#
        ]
    );
    let node = drift_after(|recipe| without_lines(recipe, "-p pigeon-node --locked"));
    assert_eq!(
        node,
        [
            r#"the table has a row the recipe lacks: (Some("pigeon-node"), None, false, false, false)"#
        ]
    );
    let release = drift_after(|recipe| without_lines(recipe, "-p pigeon-cli --release"));
    assert_eq!(
        release,
        [r#"the table has a row the recipe lacks: (Some("pigeon-cli"), None, true, false, false)"#]
    );
    let workspace = drift_after(|recipe| without_lines(recipe, "--workspace"));
    assert_eq!(
        workspace,
        [r"the table has a row the recipe lacks: (None, None, false, true, false)"]
    );
}

/// What `rows_of_recipe` says about the real recipe plus one planted row.
fn refusal_of_planted(rest: &str) -> (String, Result<BTreeSet<RecipeRow>, RecipeRefusal>) {
    let row = format!("cargo {} {rest}", tool_name());
    let read = rows_of_recipe(&format!("{}    {row}\n", recipe_text()));
    (row, read)
}

const GOOD_TAIL: &str = "--locked -- -D warnings";

#[test]
fn a_planted_row_that_does_not_start_with_the_command_is_refused_as_start() {
    let (row, read) = refusal_of_planted(&format!("-p pigeon-platform --target t {GOOD_TAIL}"));
    assert_eq!(
        read.map(|rows| rows.len()),
        Ok(RECIPE_ROWS.len() + 1),
        "the planted row itself is well formed"
    );
    for planted in [
        format!("RUSTFLAGS=-Dwarnings {row}"),
        format!("cargo build -p pigeon-platform --target t {GOOD_TAIL}"),
    ] {
        assert_eq!(
            rows_of_recipe(&format!("{}    {planted}\n", recipe_text())),
            Err(RecipeRefusal::Start { row: planted })
        );
    }
}

#[test]
fn a_planted_word_outside_the_grammar_is_refused_as_unknown() {
    for unknown in [
        "--target=t",
        "--all-features",
        "--package",
        "--features=x",
        "--target-dir=/t",
    ] {
        let (row, read) = refusal_of_planted(&format!(
            "-p pigeon-platform --target t {unknown} {GOOD_TAIL}"
        ));
        assert_eq!(
            read,
            Err(RecipeRefusal::Unknown {
                row,
                word: unknown.to_owned()
            }),
            "{unknown}"
        );
    }
}

#[test]
fn a_planted_repeat_is_refused_as_repeated() {
    for (rest, repeated) in [
        ("-p a -p b --target t", "-p"),
        ("-p a --target t --target u", "--target"),
        ("-p a --workspace --target t", "--workspace"),
        ("--workspace -p a --target t", "-p"),
        ("-p a --target t --no-deps --no-deps", "--no-deps"),
        (
            "-p a --target t --all-targets --all-targets",
            "--all-targets",
        ),
        ("-p a --target t --locked --locked", "--locked"),
    ] {
        let (row, read) = refusal_of_planted(&format!("{rest} {GOOD_TAIL}"));
        assert_eq!(
            read,
            Err(RecipeRefusal::Repeated {
                row,
                word: repeated.to_owned()
            }),
            "{rest}"
        );
    }
}

#[test]
fn a_planted_flag_without_a_value_is_refused_as_no_value() {
    for (rest, flag) in [
        ("-p a --target --no-deps", "--target"),
        ("-p --target t", "-p"),
        ("-p a --target", "--target"),
    ] {
        let (row, read) = refusal_of_planted(&format!("{rest} {GOOD_TAIL}"));
        assert_eq!(
            read,
            Err(RecipeRefusal::NoValue {
                row,
                flag: flag.to_owned()
            }),
            "{rest}"
        );
    }
    let (row, read) = refusal_of_planted("-p a --target -- -D warnings");
    assert_eq!(
        read,
        Err(RecipeRefusal::NoValue {
            row,
            flag: "--target".to_owned()
        })
    );
}

#[test]
fn a_planted_row_without_a_required_word_is_refused_as_missing() {
    let (row, read) = refusal_of_planted("--target t --locked -- -D warnings");
    assert_eq!(
        read,
        Err(RecipeRefusal::Missing {
            row,
            word: "-p or --workspace"
        })
    );
    let (row, read) = refusal_of_planted("--workspace --target t --locked -- -D warnings");
    assert_eq!(read, Err(RecipeRefusal::Missing { row, word: "-p" }));
    let (row, read) = refusal_of_planted("-p a --target t --no-deps -- -D warnings");
    assert_eq!(
        read,
        Err(RecipeRefusal::Missing {
            row,
            word: "--locked"
        })
    );
}

#[test]
fn a_planted_row_without_the_tail_is_refused_as_tail() {
    for tail in [
        "--locked",
        "--locked -- -D warnings --extra",
        "--locked -- -W warnings",
        "--locked -D warnings",
    ] {
        let (row, read) = refusal_of_planted(&format!("-p a --target t {tail}"));
        assert_eq!(read, Err(RecipeRefusal::Tail { row }), "{tail}");
    }
}

/// Every name a path of a member configuration may start with: `std`, `core`, `alloc` and the
/// library target of every package of the locked graph (all platforms, not only the member's own
/// closure: a forward ban may name a crate the member does not depend on yet).
fn known_crate_roots(metadata: &serde_json::Value) -> BTreeSet<String> {
    let mut known: BTreeSet<String> = ["std", "core", "alloc"].map(str::to_owned).into();
    for package in metadata["packages"].as_array().expect("packages") {
        for target in package["targets"].as_array().expect("targets") {
            let is_library = target["kind"].as_array().is_some_and(|kinds| {
                kinds.iter().any(|kind| {
                    ["lib", "rlib", "dylib", "cdylib", "proc-macro"]
                        .contains(&kind.as_str().unwrap_or(""))
                })
            });
            if is_library {
                known.insert(target["name"].as_str().expect("name").replace('-', "_"));
            }
        }
    }
    known
}

/// The paths of `configuration` (both arrays, shared entries and own) whose first segment is not
/// in `known`. Clippy says nothing about such a path, so the row forbids nothing.
fn unknown_roots(configuration: &str, known: &BTreeSet<String>) -> Vec<String> {
    let config = parse_config(configuration).expect("the configuration parses");
    [Lint::Methods, Lint::Types]
        .into_iter()
        .flat_map(|lint| {
            let array = config.array(lint);
            array.shared.iter().chain(&array.own)
        })
        .filter(|entry| {
            let root = entry.path.split("::").next().unwrap_or_default();
            !known.contains(root)
        })
        .map(|entry| {
            format!(
                "line {}: `{}` starts at no known crate",
                entry.line, entry.path
            )
        })
        .collect()
}

#[test]
fn every_member_configuration_path_names_a_known_crate() {
    let output = cargo_command(
        &["metadata", "--offline", "--locked", "--format-version", "1"],
        &repository_root(),
    )
    .output()
    .expect("cargo metadata can be started");
    assert!(
        output.status.success(),
        "cargo metadata failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("metadata is JSON");
    let known = known_crate_roots(&metadata);
    let members = metadata["workspace_members"].as_array().expect("members");
    assert!(!members.is_empty(), "the workspace has members");
    let mut problems = Vec::new();
    for package in metadata["packages"].as_array().expect("packages") {
        if !members.contains(&package["id"]) {
            continue;
        }
        let manifest = Path::new(package["manifest_path"].as_str().expect("manifest path"));
        let path = manifest
            .parent()
            .expect("a manifest has a directory")
            .join(member_configuration_name());
        let text =
            fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        problems.extend(
            unknown_roots(&text, &known)
                .into_iter()
                .map(|problem| format!("{}: {problem}", path.display())),
        );
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_misspelled_crate_root_is_refused_and_a_known_one_is_not() {
    let known: BTreeSet<String> = ["std", "zbus"].map(str::to_owned).into();
    let planted = |path: &str| {
        format!(
            "{} = [\n  {{ path = \"{path}\", reason = \"planted\" }},\n]\n",
            ARRAY_KEYS.0
        )
    };
    let none = Vec::<String>::new();
    assert_eq!(
        unknown_roots(&planted("zbus::connection::Builder::socket"), &known),
        none
    );
    assert_eq!(
        unknown_roots(&planted("std::time::SystemTime::now"), &known),
        none
    );
    assert_eq!(
        unknown_roots(&planted("zbuss::connection::Builder::socket"), &known).len(),
        1
    );
    assert_eq!(
        unknown_roots(&planted("Zbus::Builder::socket"), &known).len(),
        1
    );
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

// ---- PS-868 (SL-HOLD-PS868): the hand-written block of file bans ----

/// The line that opens the block of file bans in a member configuration file.
const FILE_BAN_BEGIN: &str = "  # ---- PS-868 file bans: begin";
/// The line that closes it.
const FILE_BAN_END: &str = "  # ---- PS-868 file bans: end ----";
/// The member whose configuration file holds the block the fixture is judged by.
const BLOCK_MEMBER_DIRECTORY: &str = "crates/sdk";

/// The name of the tool whose rows these are, taken from the name of the shared list
/// (`<tool>-bans.toml`) so that no literal of this file names it.
fn tool_name() -> String {
    let list_name = Path::new(LIST_PATH)
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the list path has a file name");
    list_name
        .split('-')
        .next()
        .expect("split yields at least one part")
        .to_owned()
}

/// The name of the member configuration file.
fn member_configuration_name() -> String {
    format!("{}.toml", tool_name())
}

/// The member configuration text of `directory` under the repository root.
fn member_configuration(directory: &str) -> String {
    let path = repository_root()
        .join(directory)
        .join(member_configuration_name());
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

// ---- PS-967 (SL-HOLD-PS967 8/6): the block of attempt bans ----

/// The line that opens the block of attempt bans, the line right after
/// [`FILE_BAN_END`] in every member file of [`ATTEMPT_BAN_MEMBERS`].
const ATTEMPT_BAN_BEGIN: &str = "  # ---- PS-967 attempt bans: begin";
/// The line that closes it.
const ATTEMPT_BAN_END: &str = "  # ---- PS-967 attempt bans: end ----";
/// The members whose configuration file holds both blocks; the attempt block of
/// each is byte-equal to the one of [`BLOCK_MEMBER_DIRECTORY`].
const ATTEMPT_BAN_MEMBERS: [&str; 7] = [
    "crates/cli",
    "crates/core",
    "crates/crypto",
    "crates/node",
    "crates/sdk-node",
    "crates/sdk",
    "apps/client",
];

/// The text between the marker lines of the PS-868 block and of the PS-967 block
/// of a member configuration, each line followed by a newline.
struct BanBlocks {
    file_bans: String,
    attempt_bans: String,
}

/// The line indices `(begin, end)` of the one block of `name` in `lines`, or what
/// is wrong with its markers.
fn marker_lines(
    lines: &[&str],
    (begin, end): (&str, &str),
    name: &str,
) -> Result<(usize, usize), String> {
    let indices = |is_marker: &dyn Fn(&str) -> bool| -> Vec<usize> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, line)| is_marker(line))
            .map(|(index, _)| index)
            .collect()
    };
    let begins = indices(&|line| line.starts_with(begin));
    let ends = indices(&|line| line == end);
    match (begins.as_slice(), ends.as_slice()) {
        ([], []) => Err(format!("the {name} block is missing")),
        ([], [_, ..]) => Err(format!("the {name} block is closed before it is opened")),
        ([_, _, ..], _) => Err(format!("the {name} block is opened twice")),
        ([_], []) => Err(format!("the {name} block is never closed")),
        ([_], [_, _, ..]) => Err(format!("the {name} block is closed twice")),
        ([opened], [closed]) if closed < opened => {
            Err(format!("the {name} block is closed before it is opened"))
        }
        ([opened], [closed]) => Ok((*opened, *closed)),
    }
}

/// The lines strictly between `begin` and `end`, each followed by a newline.
fn body(lines: &[&str], (begin, end): (usize, usize)) -> String {
    lines[begin + 1..end]
        .iter()
        .flat_map(|line| [*line, "\n"])
        .collect()
}

/// Both blocks of a member configuration `text`, or what is wrong with their
/// markers or their order: the PS-967 block opens on the line right after the
/// PS-868 block closes.
fn ban_blocks(text: &str) -> Result<BanBlocks, String> {
    let lines: Vec<&str> = text.lines().collect();
    let file_bans = marker_lines(&lines, (FILE_BAN_BEGIN, FILE_BAN_END), "PS-868")?;
    let attempt_bans = marker_lines(&lines, (ATTEMPT_BAN_BEGIN, ATTEMPT_BAN_END), "PS-967")?;
    if attempt_bans.0 < file_bans.1 {
        return Err("the PS-967 block opens before the PS-868 block closes".to_owned());
    }
    if attempt_bans.0 != file_bans.1 + 1 {
        return Err("a line stands between the PS-868 end and the PS-967 begin".to_owned());
    }
    Ok(BanBlocks {
        file_bans: body(&lines, file_bans),
        attempt_bans: body(&lines, attempt_bans),
    })
}

/// The `(path, reason)` entries of a block body.
fn block_entries(body: &str) -> Vec<(String, String)> {
    let config = parse_config(&format!("{} = [\n{body}]\n", ARRAY_KEYS.0))
        .unwrap_or_else(|problem| panic!("the block does not parse: {problem:?}"));
    config
        .methods
        .shared
        .into_iter()
        .map(|entry| (entry.path, entry.reason))
        .collect()
}

/// The paths named twice, within one block or across the two, one line each.
fn duplicate_path_problems(blocks: &BanBlocks) -> Vec<String> {
    let mut seen = BTreeSet::new();
    block_entries(&blocks.file_bans)
        .into_iter()
        .chain(block_entries(&blocks.attempt_bans))
        .filter(|(path, _)| !seen.insert(path.clone()))
        .map(|(path, _)| format!("a path is named twice: {path}"))
        .collect()
}

/// The members of `members` (`(directory, text)`) whose blocks are malformed or
/// out of order, name a path twice, or whose PS-967 block is not byte-equal to the
/// one of [`BLOCK_MEMBER_DIRECTORY`], one line each.
fn attempt_ban_problems(members: &[(&str, String)]) -> Vec<String> {
    let reference = members
        .iter()
        .find(|(directory, _)| *directory == BLOCK_MEMBER_DIRECTORY)
        .and_then(|(_, text)| ban_blocks(text).ok())
        .map(|blocks| blocks.attempt_bans);
    let mut problems = Vec::new();
    for (directory, text) in members {
        match ban_blocks(text) {
            Err(problem) => problems.push(format!("{directory}: {problem}")),
            Ok(blocks) => {
                problems.extend(
                    duplicate_path_problems(&blocks)
                        .into_iter()
                        .map(|problem| format!("{directory}: {problem}")),
                );
                if reference.as_ref() != Some(&blocks.attempt_bans) {
                    problems.push(format!(
                        "{directory}: the PS-967 block differs from the one of {BLOCK_MEMBER_DIRECTORY}"
                    ));
                }
            }
        }
    }
    problems
}

/// The entries of both blocks of `text`, PS-868 first: the bans the fixture
/// member `file-bans` is judged by.
fn file_ban_block(text: &str) -> Vec<(String, String)> {
    let blocks = ban_blocks(text).unwrap_or_else(|problem| panic!("{problem}"));
    let mut entries = block_entries(&blocks.file_bans);
    entries.extend(block_entries(&blocks.attempt_bans));
    entries
}

/// The texts of every member of [`ATTEMPT_BAN_MEMBERS`].
fn attempt_ban_member_texts() -> Vec<(&'static str, String)> {
    ATTEMPT_BAN_MEMBERS
        .iter()
        .map(|directory| (*directory, member_configuration(directory)))
        .collect()
}

/// `text` with the line `from` replaced by the lines `to` (no line when empty).
fn with_line_replaced(text: &str, from: &str, to: &[&str]) -> String {
    assert!(
        text.contains(from),
        "the line to plant over is missing: {from}"
    );
    text.lines()
        .flat_map(|line| {
            if line == from {
                to.to_vec()
            } else {
                vec![line]
            }
        })
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// The sdk member configuration with `text` in place of its own, the six others
/// read from the repository.
fn with_sdk_text(text: &str) -> Vec<(&'static str, String)> {
    with_member_text(BLOCK_MEMBER_DIRECTORY, |_| text.to_owned())
}

#[test]
fn every_member_holds_the_attempt_bans_right_after_the_file_bans() {
    let members = attempt_ban_member_texts();
    assert_eq!(members.len(), 7);

    let problems = attempt_ban_problems(&members);

    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The lines of the PS-967 block of the sdk member file, markers included.
fn attempt_block_lines(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let (begin, end) = marker_lines(&lines, (ATTEMPT_BAN_BEGIN, ATTEMPT_BAN_END), "PS-967")
        .expect("the real sdk block");
    lines[begin..=end]
        .iter()
        .map(|line| (*line).to_owned())
        .collect()
}

/// Negative controls of SL-HOLD-PS967 8/6 cases 1, 2, 4 and 5: each planted text
/// goes through the parser; no real file is edited.
#[test]
fn a_misplaced_or_diverging_attempt_block_is_refused() {
    let sdk = member_configuration(BLOCK_MEMBER_DIRECTORY);
    let block = attempt_block_lines(&sdk);
    let block: Vec<&str> = block.iter().map(String::as_str).collect();
    let (begin, end) = (block[0], block[block.len() - 1]);
    let first_ban = block[1];
    let first_file_ban = sdk
        .lines()
        .skip_while(|line| !line.starts_with(FILE_BAN_BEGIN))
        .nth(1)
        .expect("a PS-868 entry");
    let file_begin = sdk
        .lines()
        .find(|line| line.starts_with(FILE_BAN_BEGIN))
        .expect("the PS-868 begin");
    let without_block = block
        .iter()
        .skip(1)
        .fold(with_line_replaced(&sdk, begin, &[]), |text, line| {
            with_line_replaced(&text, line, &[])
        });
    let mut block_then_file_begin = block.clone();
    block_then_file_begin.push(file_begin);
    let mut file_begin_then_block = vec![file_begin];
    file_begin_then_block.extend(&block);
    let refused = [
        // Case 1: missing, opened twice, never closed, closed before opened.
        (without_block.clone(), "the PS-967 block is missing"),
        (
            with_line_replaced(&sdk, begin, &[begin, begin]),
            "the PS-967 block is opened twice",
        ),
        (
            with_line_replaced(&sdk, end, &[]),
            "the PS-967 block is never closed",
        ),
        (
            with_line_replaced(&with_line_replaced(&sdk, end, &[]), begin, &[end, begin]),
            "the PS-967 block is closed before it is opened",
        ),
        // Case 2: before the PS-868 end, nested in it, a line between.
        (
            with_line_replaced(&without_block, file_begin, &block_then_file_begin),
            "the PS-967 block opens before the PS-868 block closes",
        ),
        (
            with_line_replaced(&without_block, file_begin, &file_begin_then_block),
            "the PS-967 block opens before the PS-868 block closes",
        ),
        (
            with_line_replaced(&sdk, begin, &["  # a line between", begin]),
            "a line stands between the PS-868 end and the PS-967 begin",
        ),
        // Case 4: one path in both blocks, a path twice in one.
        (
            with_line_replaced(&sdk, first_ban, &[first_ban, first_file_ban]),
            "a path is named twice: ",
        ),
        (
            with_line_replaced(&sdk, first_ban, &[first_ban, first_ban]),
            "a path is named twice: ",
        ),
    ];
    for (text, expected) in refused {
        let problems = attempt_ban_problems(&with_sdk_text(&text));
        assert!(
            problems
                .iter()
                .any(|problem| problem.starts_with(&format!("crates/sdk: {expected}"))),
            "{expected}: {problems:?}"
        );
    }

    // Case 1 in each other member (the block missing there), and case 5: one
    // member whose block differs by one byte of a reason.
    let one_byte_off = first_ban.replacen("only", "Only", 1);
    for directory in ATTEMPT_BAN_MEMBERS {
        if directory == BLOCK_MEMBER_DIRECTORY {
            continue;
        }
        let missing = with_member_text(directory, |text| {
            block.iter().fold(text.to_owned(), |text, line| {
                with_line_replaced(&text, line, &[])
            })
        });
        assert_eq!(
            attempt_ban_problems(&missing),
            [format!("{directory}: the PS-967 block is missing")]
        );
        let diverging = with_member_text(directory, |text| {
            with_line_replaced(text, first_ban, &[&one_byte_off])
        });
        assert_eq!(
            attempt_ban_problems(&diverging),
            [format!(
                "{directory}: the PS-967 block differs from the one of {BLOCK_MEMBER_DIRECTORY}"
            )]
        );
    }
}

/// The texts of every member of [`ATTEMPT_BAN_MEMBERS`], the one of `directory`
/// passed through `plant`.
fn with_member_text(
    directory: &str,
    plant: impl Fn(&str) -> String,
) -> Vec<(&'static str, String)> {
    attempt_ban_member_texts()
        .into_iter()
        .map(|(member, text)| {
            if member == directory {
                (member, plant(&text))
            } else {
                (member, text)
            }
        })
        .collect()
}

fn file_ban_planted() -> BTreeSet<String> {
    let text = fs::read_to_string(fixture_root().join("file-bans-planted.txt"))
        .expect("the list of planted file bans");
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Prepares the fixture workspace with the block of the real member file as the
/// configuration of `file-bans`, and runs the linter on that member alone.
fn run_file_bans(scratch: &Scratch, block: &[(String, String)]) -> (bool, Run, String) {
    prepare(&scratch.workspace(), &BanList::default(), &[], &[]);
    let pairs: Vec<(&str, &str)> = block
        .iter()
        .map(|(path, reason)| (path.as_str(), reason.as_str()))
        .collect();
    let config = format!(
        "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n{}{}",
        render_array(ARRAY_KEYS.0, &pairs, &[]),
        render_array(ARRAY_KEYS.1, &[], &[])
    );
    fs::write(
        scratch
            .workspace()
            .join("file-bans")
            .join(member_configuration_name()),
        config,
    )
    .expect("write the member configuration");
    run_clippy(
        &scratch.workspace(),
        &["--package", "file-bans", "--all-targets"],
    )
}

#[test]
fn each_file_ban_fires_exactly_once_in_the_fixture() {
    let block = file_ban_block(&member_configuration(BLOCK_MEMBER_DIRECTORY));
    let entries: BTreeSet<String> = block.iter().map(|(path, _)| path.clone()).collect();
    assert_eq!(entries.len(), block.len(), "a path is in the blocks twice");
    let planted = file_ban_planted();
    // SL-HOLD-PS967 8/6 case 3: the union of both blocks and the planted uses of
    // workspace/file-bans/src/forms.rs, both directions, each with its control.
    let problems = row_plant_problems(&entries, &planted);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for ban in &entries {
        let mut one_ban_short = entries.clone();
        one_ban_short.remove(ban);
        assert_eq!(
            row_plant_problems(&one_ban_short, &planted),
            [format!("plant without a row: {ban}")]
        );
        let mut one_plant_short = planted.clone();
        one_plant_short.remove(ban);
        assert_eq!(
            row_plant_problems(&entries, &one_plant_short),
            [format!("row without a plant: {ban}")]
        );
    }
    let scratch = Scratch::new("file-bans");

    let (success, run, stderr) = run_file_bans(&scratch, &block);

    assert!(success, "the linter failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "a ban is unusable: {:?}",
        run.config_warnings
    );
    let in_forms = |hit: &pigeon_guards::clippybans::Hit| {
        hit.package == "file-bans" && hit.file.ends_with("src/forms.rs")
    };
    let problems = coverage_problems(planted.iter().map(String::as_str), &run.hits, in_forms);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A block entry without a planted use is reported as missing.
    let missing = coverage_problems(
        planted
            .iter()
            .map(String::as_str)
            .chain(["std::fs::no_such_function"]),
        &run.hits,
        in_forms,
    );
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].contains("no_such_function") && missing[0].contains("was not reported"));
}

/// `(file stem under spellings, path of its single hit)` of `file-bans-spellings.txt`.
fn spellings() -> Vec<(String, String)> {
    let text = fs::read_to_string(fixture_root().join("file-bans-spellings.txt"))
        .expect("the list of spellings");
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (file, path) = line
                .split_once(' ')
                .unwrap_or_else(|| panic!("a row is `<file> <path>`: {line}"));
            (file.to_owned(), path.to_owned())
        })
        .collect()
}

#[test]
fn every_spelling_of_a_file_mutator_is_reported() {
    let block = file_ban_block(&member_configuration(BLOCK_MEMBER_DIRECTORY));
    let spellings = spellings();
    let directory = fixture_root().join("workspace/file-bans/src/spellings");
    let on_disk: BTreeSet<String> = fs::read_dir(&directory)
        .expect("the spellings directory")
        .map(|entry| {
            entry
                .expect("directory entry")
                .path()
                .file_stem()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let listed: BTreeSet<String> = spellings.iter().map(|(file, _)| file.clone()).collect();
    assert_eq!(
        on_disk, listed,
        "file-bans-spellings.txt and the spellings directory differ"
    );
    let scratch = Scratch::new("spellings");

    let (success, run, stderr) = run_file_bans(&scratch, &block);

    assert!(success, "the linter failed on the fixture:\n{stderr}");
    for (file, path) in &spellings {
        let suffix = format!("src/spellings/{file}.rs");
        let hits: Vec<&str> = run
            .hits
            .iter()
            .filter(|hit| hit.package == "file-bans" && hit.file.ends_with(&suffix))
            .map(|hit| hit.path.as_str())
            .collect();
        assert_eq!(
            hits,
            [path.as_str()],
            "the spelling in {file} must be reported once, as `{path}`"
        );
    }
}

// ---- PS-765 (SL-HOLD-PS765 H3): the clock rule rows of the sdk ----

/// What the reason of every row of the clock rule starts with.
const CLOCK_ROW_PREFIX: &str = "clock rule (PS-765): ";
/// The row that has no plant: the three reviewed `expect` sites are its control.
const START_ROW: &str = "pigeon_platform::monotonic::SuspendCountingClock::start";

/// The clock rows of a member configuration, `(methods, types)`, as `(path, reason)`.
struct ClockRows {
    methods: Vec<(String, String)>,
    types: Vec<(String, String)>,
}

impl ClockRows {
    /// The paths of every row, `SuspendCountingClock::start` included.
    fn paths(&self) -> BTreeSet<String> {
        self.methods
            .iter()
            .chain(&self.types)
            .map(|(path, _)| path.clone())
            .collect()
    }
}

/// The entries below the marker of `directory`'s member configuration whose reason starts
/// with [`CLOCK_ROW_PREFIX`], read verbatim.
fn clock_rows(directory: &str) -> ClockRows {
    let config = parse_config(&member_configuration(directory))
        .unwrap_or_else(|problem| panic!("the member configuration does not parse: {problem:?}"));
    let of = |array: &pigeon_guards::clippybans::Array| -> Vec<(String, String)> {
        array
            .own
            .iter()
            .filter(|entry| entry.reason.starts_with(CLOCK_ROW_PREFIX))
            .map(|entry| (entry.path.clone(), entry.reason.clone()))
            .collect()
    };
    ClockRows {
        methods: of(&config.methods),
        types: of(&config.types),
    }
}

/// `(file stem, paths its hits must name)` of `sdk-clock-shapes.txt`.
fn clock_shapes() -> Vec<(String, BTreeSet<String>)> {
    let text = fs::read_to_string(fixture_root().join("sdk-clock-shapes.txt"))
        .expect("the list of clock shapes");
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut words = line.split(' ');
            let file = words
                .next()
                .unwrap_or_else(|| panic!("a row is `<file> <path>...`: {line}"));
            let paths: BTreeSet<String> = words.map(str::to_owned).collect();
            assert!(!paths.is_empty(), "a shape without a path: {line}");
            (file.to_owned(), paths)
        })
        .collect()
}

/// The differences between the rows and the planted paths, one line each.
fn row_plant_problems(rows: &BTreeSet<String>, planted: &BTreeSet<String>) -> Vec<String> {
    let without_plant = rows
        .difference(planted)
        .map(|path| format!("row without a plant: {path}"));
    let without_row = planted
        .difference(rows)
        .map(|path| format!("plant without a row: {path}"));
    without_plant.chain(without_row).collect()
}

#[test]
fn every_sdk_clock_row_fires_on_its_planted_use() {
    let rows = clock_rows(BLOCK_MEMBER_DIRECTORY);
    let all_paths = rows.paths();
    assert!(
        all_paths.contains(START_ROW),
        "the start row is missing from the member configuration"
    );
    let fixture_paths: BTreeSet<String> = all_paths
        .iter()
        .filter(|path| path.as_str() != START_ROW)
        .cloned()
        .collect();
    let shapes = clock_shapes();
    let planted: BTreeSet<String> = shapes
        .iter()
        .flat_map(|(_, paths)| paths.iter().cloned())
        .collect();

    let problems = row_plant_problems(&fixture_paths, &planted);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // Each direction fails on its own: a row nothing plants, and a plant no row names.
    let some_row = fixture_paths.iter().next().expect("the rows are not empty");
    let mut one_row_short = fixture_paths.clone();
    one_row_short.remove(some_row);
    assert_eq!(
        row_plant_problems(&one_row_short, &planted),
        [format!("plant without a row: {some_row}")]
    );
    let mut one_plant_short = planted.clone();
    one_plant_short.remove(some_row);
    assert_eq!(
        row_plant_problems(&fixture_paths, &one_plant_short),
        [format!("row without a plant: {some_row}")]
    );

    let directory = fixture_root().join("workspace/sdk-clock/src/shapes");
    let on_disk: BTreeSet<String> = fs::read_dir(&directory)
        .expect("the shapes directory")
        .map(|entry| {
            entry
                .expect("directory entry")
                .path()
                .file_stem()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let listed: BTreeSet<String> = shapes.iter().map(|(file, _)| file.clone()).collect();
    assert_eq!(
        on_disk, listed,
        "sdk-clock-shapes.txt and the shapes directory differ"
    );

    let scratch = Scratch::new("sdk-clock");
    let (success, run, stderr) = run_clock_rows(&scratch, &rows);
    assert!(success, "the linter failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "a row is unusable: {:?}",
        run.config_warnings
    );
    for (file, expected) in &shapes {
        let suffix = format!("src/shapes/{file}.rs");
        let reported: BTreeSet<String> = run
            .hits
            .iter()
            .filter(|hit| hit.package == "sdk-clock" && hit.file.ends_with(&suffix))
            .map(|hit| hit.path.clone())
            .collect();
        assert_eq!(&reported, expected, "the hits of {file}");
    }
}

/// The entries as the borrowed pairs `render_array` takes.
fn borrowed(entries: &[(String, String)]) -> Vec<(&str, &str)> {
    entries
        .iter()
        .map(|(path, reason)| (path.as_str(), reason.as_str()))
        .collect()
}

/// Prepares the fixture workspace with the clock rows (the start row left out: nothing
/// in the fixture resolves it) as the configuration of `sdk-clock`, and runs the linter
/// on that member alone.
fn run_clock_rows(scratch: &Scratch, rows: &ClockRows) -> (bool, Run, String) {
    prepare(&scratch.workspace(), &BanList::default(), &[], &[]);
    let kept = |entries: &[(String, String)]| -> Vec<(String, String)> {
        entries
            .iter()
            .filter(|(path, _)| path != START_ROW)
            .cloned()
            .collect()
    };
    let (methods, types) = (kept(&rows.methods), kept(&rows.types));
    let config = format!(
        "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n{}{}",
        render_array(ARRAY_KEYS.0, &borrowed(&methods), &[]),
        render_array(ARRAY_KEYS.1, &borrowed(&types), &[])
    );
    fs::write(
        scratch
            .workspace()
            .join("sdk-clock")
            .join(member_configuration_name()),
        config,
    )
    .expect("write the member configuration");
    run_clippy(
        &scratch.workspace(),
        &["--package", "sdk-clock", "--all-targets"],
    )
}

// ---- PS-778: the new-device block (ADR 0004 section 12) ----

/// The crate whose member configuration holds the block, and its package.
const NEW_DEVICE_DIRECTORY: &str = "crates/new-device";
const NEW_DEVICE_PACKAGE: &str = "pigeon-new-device";

/// `(path, reason)` of each entry of one array.
type Rows = Vec<(String, String)>;

/// The entries below the marker of the new-device member configuration as `(methods, types)`,
/// read verbatim. The member has no other crate-specific entry, so every one is a row of the block.
fn new_device_rows() -> (Rows, Rows) {
    let config = parse_config(&member_configuration(NEW_DEVICE_DIRECTORY))
        .unwrap_or_else(|problem| panic!("the member configuration does not parse: {problem:?}"));
    let own = |array: &pigeon_guards::clippybans::Array| -> Rows {
        array
            .own
            .iter()
            .map(|entry| (entry.path.clone(), entry.reason.clone()))
            .collect()
    };
    (own(&config.methods), own(&config.types))
}

/// The paths planted in `workspace/new-device/src/forms.rs`, one per line of the list.
fn new_device_planted() -> BTreeSet<String> {
    planted_paths("new-device-planted.txt")
}

/// The paths of the planted list `name` of the fixture root: one per line, blank lines and
/// `#` comments skipped.
fn planted_paths(name: &str) -> BTreeSet<String> {
    let text = fs::read_to_string(fixture_root().join(name))
        .unwrap_or_else(|error| panic!("the list of planted uses {name}: {error}"));
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// Prepares the fixture workspace with the rows of the real member file as the configuration of
/// `new-device`, and runs the linter on that member alone.
fn run_new_device_rows(
    scratch: &Scratch,
    methods: &[(String, String)],
    types: &[(String, String)],
) -> (bool, Run, String) {
    run_member_rows(scratch, "new-device", methods, types)
}

/// Prepares the fixture workspace with `methods` and `types` as the whole configuration of the
/// fixture member `member`, and runs the linter on that member alone.
fn run_member_rows(
    scratch: &Scratch,
    member: &str,
    methods: &[(String, String)],
    types: &[(String, String)],
) -> (bool, Run, String) {
    prepare(&scratch.workspace(), &BanList::default(), &[], &[]);
    let config = format!(
        "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n{}{}",
        render_array(ARRAY_KEYS.0, &borrowed(methods), &[]),
        render_array(ARRAY_KEYS.1, &borrowed(types), &[])
    );
    fs::write(
        scratch
            .workspace()
            .join(member)
            .join(member_configuration_name()),
        config,
    )
    .expect("write the member configuration");
    run_clippy(
        &scratch.workspace(),
        &["--package", member, "--all-targets"],
    )
}

#[test]
fn every_new_device_row_fires_exactly_once_on_its_planted_use() {
    let (methods, types) = new_device_rows();
    let rows: BTreeSet<String> = methods
        .iter()
        .chain(&types)
        .map(|(path, _)| path.clone())
        .collect();
    assert_eq!(
        rows.len(),
        methods.len() + types.len(),
        "a path is in the block twice"
    );
    let planted = new_device_planted();
    let problems = row_plant_problems(&rows, &planted);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // Each direction fails on its own: a row nothing plants, and a plant no row names.
    let some_row = rows.iter().next().expect("the block is not empty");
    let mut one_row_short = rows.clone();
    one_row_short.remove(some_row);
    assert_eq!(
        row_plant_problems(&one_row_short, &planted),
        [format!("plant without a row: {some_row}")]
    );
    let mut one_plant_short = planted.clone();
    one_plant_short.remove(some_row);
    assert_eq!(
        row_plant_problems(&rows, &one_plant_short),
        [format!("row without a plant: {some_row}")]
    );

    let scratch = Scratch::new("new-device");
    let (success, run, stderr) = run_new_device_rows(&scratch, &methods, &types);
    assert!(success, "the linter failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "a row is unusable: {:?}",
        run.config_warnings
    );
    let in_forms = |hit: &pigeon_guards::clippybans::Hit| {
        hit.package == "new-device" && hit.file.ends_with("src/forms.rs")
    };
    let problems = coverage_problems(planted.iter().map(String::as_str), &run.hits, in_forms);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A row without a planted use is reported as missing.
    let missing = coverage_problems(
        planted
            .iter()
            .map(String::as_str)
            .chain(["std::fs::no_such_function"]),
        &run.hits,
        in_forms,
    );
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].contains("no_such_function") && missing[0].contains("was not reported"));
}

#[test]
fn the_new_device_crate_has_no_pinned_suppression_row() {
    let table = pigeon_guards::suppression_sites::table().expect("the suppression table parses");
    assert_eq!(
        table.files_of(NEW_DEVICE_PACKAGE),
        Vec::<&str>::new(),
        "a row of tools/guards/keylint/suppression-sites.txt would let an `expect` excuse a banned use"
    );
    // The negative control: the same question answers yes for a table that has such a row.
    let planted = format!(
        "row {NEW_DEVICE_PACKAGE} src/lib.rs disallowed_methods\nsite pigeon_new_device::open let_statement {}\n",
        "0".repeat(64)
    );
    let table =
        pigeon_guards::pinned_sites::Table::parse(&planted).expect("the planted table parses");
    assert_eq!(table.files_of(NEW_DEVICE_PACKAGE), ["src/lib.rs"]);
}

// ---- PS-766: the seed rows of pigeon-core, pigeon-sdk and new-device ----

/// The three paths every seed block carries, in the order of `workspace/seed-bans/src/forms.rs`:
/// the two parsers of a seed and the accessor that lends the seed of an account. The seed block of
/// `pigeon-sdk` has a fourth entry, `DeviceAccount::seed`, that no other crate can name; its
/// control is the pinned `expect` of the provisioning writer.
const SEED_PATHS: [&str; 3] = [
    "pigeon_crypto::seed::Seed::from_provisioning",
    "pigeon_crypto::seed::Seed::parse_typed",
    "pigeon_core::account::Account::seed",
];

/// The members whose configuration carries the seed block.
const SEED_DIRECTORIES: [&str; 3] = ["crates/core", "crates/sdk", "crates/new-device"];

/// The entries of the three seed paths in the methods array of `directory`'s member
/// configuration, read verbatim, in the order of [`SEED_PATHS`]; each is required.
fn seed_rows(directory: &str) -> Rows {
    let config = parse_config(&member_configuration(directory))
        .unwrap_or_else(|problem| panic!("the member configuration does not parse: {problem:?}"));
    SEED_PATHS
        .iter()
        .map(|path| {
            let mut found = config
                .methods
                .own
                .iter()
                .filter(|entry| entry.path == *path)
                .map(|entry| (entry.path.clone(), entry.reason.clone()));
            let row = found
                .next()
                .unwrap_or_else(|| panic!("{directory} has no seed entry `{path}`"));
            assert!(found.next().is_none(), "{directory} has `{path}` twice");
            row
        })
        .collect()
}

#[test]
fn the_seed_rows_read_the_same_in_core_sdk_and_new_device() {
    let core = seed_rows(SEED_DIRECTORIES[0]);
    for directory in &SEED_DIRECTORIES[1..] {
        assert_eq!(
            seed_rows(directory),
            core,
            "{directory} carries other seed rows than {}",
            SEED_DIRECTORIES[0]
        );
    }
    // The negative control: a reworded reason is a difference.
    let mut reworded = core.clone();
    reworded[0].1.push_str(" and more");
    assert_ne!(reworded, core);
}

#[test]
fn every_seed_row_fires_exactly_once_on_its_planted_use() {
    let rows = seed_rows(SEED_DIRECTORIES[0]);
    let paths: BTreeSet<String> = rows.iter().map(|(path, _)| path.clone()).collect();
    // Each plant is one function of `forms.rs`: the file holds exactly as many `pub fn` as rows.
    let forms = fs::read_to_string(fixture_root().join("workspace/seed-bans/src/forms.rs"))
        .expect("the planted seed uses");
    assert_eq!(forms.matches("\npub fn ").count(), SEED_PATHS.len());

    let scratch = Scratch::new("seed-bans");
    prepare(&scratch.workspace(), &BanList::default(), &[], &[]);
    let config = format!(
        "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\n{}{}",
        render_array(ARRAY_KEYS.0, &borrowed(&rows), &[]),
        render_array(ARRAY_KEYS.1, &[], &[])
    );
    fs::write(
        scratch
            .workspace()
            .join("seed-bans")
            .join(member_configuration_name()),
        config,
    )
    .expect("write the member configuration");
    let (success, run, stderr) = run_clippy(
        &scratch.workspace(),
        &["--package", "seed-bans", "--all-targets"],
    );
    assert!(success, "the linter failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "a row is unusable: {:?}",
        run.config_warnings
    );
    let in_forms = |hit: &pigeon_guards::clippybans::Hit| {
        hit.package == "seed-bans" && hit.file.ends_with("src/forms.rs")
    };
    let problems = coverage_problems(paths.iter().map(String::as_str), &run.hits, in_forms);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A row without a planted use is reported as missing.
    let missing = coverage_problems(
        paths
            .iter()
            .map(String::as_str)
            .chain(["pigeon_core::account::Account::no_such_function"]),
        &run.hits,
        in_forms,
    );
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].contains("no_such_function") && missing[0].contains("was not reported"));
}

// ---- PS-1319: the barrier file bans of pigeon-platform and pigeon-store ----

/// The line that opens the block of barrier file bans in the member configuration of a crate that
/// writes profile files.
const BARRIER_BAN_BEGIN: &str = "  # ---- PS-1319 file bans: begin";
/// The line that closes it.
const BARRIER_BAN_END: &str = "  # ---- PS-1319 file bans: end ----";

/// The entries of the barrier block of the member configuration of `directory`, read verbatim. The
/// block must stand in the methods array below the crate marker: each of its entries is one of
/// the crate's own method entries.
fn barrier_ban_rows(directory: &str) -> Rows {
    let text = member_configuration(directory);
    let lines: Vec<&str> = text.lines().collect();
    let markers = marker_lines(&lines, (BARRIER_BAN_BEGIN, BARRIER_BAN_END), "PS-1319")
        .unwrap_or_else(|problem| panic!("{directory}: {problem}"));
    let rows = block_entries(&body(&lines, markers));
    let config = parse_config(&text)
        .unwrap_or_else(|problem| panic!("the member configuration does not parse: {problem:?}"));
    for (path, reason) in &rows {
        assert!(
            config
                .methods
                .own
                .iter()
                .any(|entry| entry.path == *path && entry.reason == *reason),
            "{directory}: `{path}` of the PS-1319 block is no own method entry below the marker"
        );
    }
    rows
}

/// The rows of the barrier block of `directory` against the fixture member `member` and its
/// planted list `<member>-planted.txt`: the same set both ways, and each row reported exactly
/// once on the real linter.
fn assert_every_barrier_row_fires_once(directory: &str, member: &str) {
    let rows = barrier_ban_rows(directory);
    let paths: BTreeSet<String> = rows.iter().map(|(path, _)| path.clone()).collect();
    assert_eq!(
        paths.len(),
        rows.len(),
        "{directory}: a path is in the block twice"
    );
    let planted = planted_paths(&format!("{member}-planted.txt"));
    let problems = row_plant_problems(&paths, &planted);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // Each direction fails on its own: a row nothing plants, and a plant no row names.
    let some_row = paths.iter().next().expect("the block is not empty");
    let mut one_row_short = paths.clone();
    one_row_short.remove(some_row);
    assert_eq!(
        row_plant_problems(&one_row_short, &planted),
        [format!("plant without a row: {some_row}")]
    );
    let mut one_plant_short = planted.clone();
    one_plant_short.remove(some_row);
    assert_eq!(
        row_plant_problems(&paths, &one_plant_short),
        [format!("row without a plant: {some_row}")]
    );

    let scratch = Scratch::new(member);
    let (success, run, stderr) = run_member_rows(&scratch, member, &rows, &[]);
    assert!(success, "the linter failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "a row is unusable: {:?}",
        run.config_warnings
    );
    let in_forms = |hit: &pigeon_guards::clippybans::Hit| {
        hit.package == member && hit.file.ends_with("src/forms.rs")
    };
    let problems = coverage_problems(planted.iter().map(String::as_str), &run.hits, in_forms);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // A row without a planted use is reported as missing.
    let missing = coverage_problems(
        planted
            .iter()
            .map(String::as_str)
            .chain(["std::fs::no_such_function"]),
        &run.hits,
        in_forms,
    );
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].contains("no_such_function") && missing[0].contains("was not reported"));
}

#[test]
fn every_platform_file_row_fires_exactly_once_on_its_planted_use() {
    assert_every_barrier_row_fires_once("crates/platform", "platform-file-bans");
}

#[test]
fn every_store_file_row_fires_exactly_once_on_its_planted_use() {
    assert_every_barrier_row_fires_once("crates/store", "store-file-bans");
}
