// SPDX-License-Identifier: AGPL-3.0-only
//! The harness of the clippy ban tests: the repository and fixture locations, the `cargo` commands
//! (never with a configuration directory from the environment), the scratch copy of the fixture
//! workspace with its generated member files, and the runners of one fixture member.

use pigeon_guards::clippybans::{
    ARRAY_KEYS, BanList, LIST_PATH, Lint, Run, entries_reaching, locked_closure, parse_list,
    read_clippy_json, render_array, unexpected_warnings,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `cargo` this file starts. `CLIPPY_CONF_DIR` is removed: set by a
/// nextest setup script or `NEXTEST_ENV` it would point clippy at another
/// configuration file, and the oracle would judge that file instead of the
/// member's own (the build-file scan of `Rule::ClippyBans` is the second line).
pub(super) fn cargo_command(arguments: &[&str], directory: &Path) -> Command {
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

pub(super) fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/clippy-bans")
}

pub(super) fn real_list() -> BanList {
    let text = fs::read_to_string(repository_root().join("tools/guards/clippy-bans.toml"))
        .expect("the ban list is readable");
    parse_list(&text).expect("the ban list parses")
}

/// A scratch copy of the fixture, removed on drop.
pub(super) struct Scratch(PathBuf);

impl Scratch {
    pub(super) fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("td-bans-fix-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        copy_directory(&fixture_root(), &root);
        Self(root)
    }

    pub(super) fn workspace(&self) -> PathBuf {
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
const MEMBERS: [&str; 11] = [
    "bans",
    "build-script",
    "never-spelled",
    "file-bans",
    "sdk-clock",
    "new-device",
    "platform-file-bans",
    "store-file-bans",
    "sqlcipher-file-bans",
    "rand-spellings",
    "client-log-sinks",
];

/// Writes the repository lock, lets cargo add the fixture packages to it (the
/// versions stay the reviewed ones), and writes one `clippy.toml` per member
/// holding the list entries that reach that member's closure, the way
/// `Rule::ClippyBans` expects a real member to look. `extra_methods` and `extra_types` are added
/// below the marker of `never-spelled`.
pub(super) fn prepare(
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
pub(super) fn run_clippy(workspace: &Path, arguments: &[&str]) -> (bool, Run, String) {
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

/// The name of the tool whose rows these are, taken from the name of the shared list
/// (`<tool>-bans.toml`) so that no literal of this file names it.
pub(super) fn tool_name() -> String {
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
pub(super) fn member_configuration_name() -> String {
    format!("{}.toml", tool_name())
}

/// The member configuration text of `directory` under the repository root.
pub(super) fn member_configuration(directory: &str) -> String {
    let path = repository_root()
        .join(directory)
        .join(member_configuration_name());
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The entries as the borrowed pairs `render_array` takes.
pub(super) fn borrowed(entries: &[(String, String)]) -> Vec<(&str, &str)> {
    entries
        .iter()
        .map(|(path, reason)| (path.as_str(), reason.as_str()))
        .collect()
}

/// `(path, reason)` of each entry of one array.
pub(super) type Rows = Vec<(String, String)>;

/// The paths of the planted list `name` of the fixture root: one per line, blank lines and
/// `#` comments skipped.
pub(super) fn planted_paths(name: &str) -> BTreeSet<String> {
    let text = fs::read_to_string(fixture_root().join(name))
        .unwrap_or_else(|error| panic!("the list of planted uses {name}: {error}"));
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// The differences between the rows and the planted paths, one line each.
pub(super) fn row_plant_problems(
    rows: &BTreeSet<String>,
    planted: &BTreeSet<String>,
) -> Vec<String> {
    let without_plant = rows
        .difference(planted)
        .map(|path| format!("row without a plant: {path}"));
    let without_row = planted
        .difference(rows)
        .map(|path| format!("plant without a row: {path}"));
    without_plant.chain(without_row).collect()
}

/// Prepares the fixture workspace with `methods` and `types` as the whole configuration of the
/// fixture member `member`, and runs the linter on that member alone.
pub(super) fn run_member_rows(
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
