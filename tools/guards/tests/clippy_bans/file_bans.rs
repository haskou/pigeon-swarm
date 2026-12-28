// SPDX-License-Identifier: AGPL-3.0-only
//! The file-ban rows of the member configuration files read verbatim against fixture members: the
//! first segment of every path names a known crate, the file bans of the sdk and every spelling of a
//! file mutator are reported exactly once, and so are the barrier file bans of the platform, store
//! and `SQLCipher` backend crates.

use crate::fixture::{
    Rows, Scratch, cargo_command, fixture_root, member_configuration, member_configuration_name,
    planted_paths, prepare, repository_root, row_plant_problems, run_clippy, run_member_rows,
};
use crate::member_blocks::{
    BLOCK_MEMBER_DIRECTORY, block_entries, body, file_ban_block, marker_lines,
};
use pigeon_guards::clippybans::{
    ARRAY_KEYS, BanList, Lint, Run, coverage_problems, parse_config, render_array,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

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
    // The union of both blocks and the planted uses of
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

// ---- the own blocks read verbatim: the barrier file bans of pigeon-platform, pigeon-store and
// pigeon-sqlcipher, and the log sink bans of pigeon-client ----

/// The marker lines `(begin, end)` and the name of a block of the crate's own method entries that a
/// member configuration holds between them.
type OwnBlock = (&'static str, &'static str, &'static str);
/// The block of barrier file bans of a crate that writes profile files.
const BARRIER_BLOCK: OwnBlock = (
    "  # ---- durability barrier file bans: begin",
    "  # ---- durability barrier file bans: end ----",
    "durability barrier",
);
/// The block of log sink bans of the client.
const LOG_SINK_BLOCK: OwnBlock = (
    "  # ---- log sink bans: begin",
    "  # ---- log sink bans: end ----",
    "log sink",
);

/// The entries of `block` in the member configuration of `directory`, read verbatim. The block must
/// stand in the methods array below the crate marker: each of its entries is one of the crate's own
/// method entries.
fn own_block_rows(directory: &str, (begin, end, name): OwnBlock) -> Rows {
    let text = member_configuration(directory);
    let lines: Vec<&str> = text.lines().collect();
    let markers = marker_lines(&lines, (begin, end), name)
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
            "{directory}: `{path}` of the {name} block is no own method entry below the marker"
        );
    }
    rows
}

/// The rows of `block` of `directory` against the fixture member `member` and its planted list
/// `<member>-planted.txt`: the same set both ways, and each row reported exactly once on the real
/// linter.
fn assert_every_row_fires_once(directory: &str, block: OwnBlock, member: &str) {
    let rows = own_block_rows(directory, block);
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
    assert_every_row_fires_once("crates/platform", BARRIER_BLOCK, "platform-file-bans");
}

#[test]
fn every_store_file_row_fires_exactly_once_on_its_planted_use() {
    assert_every_row_fires_once("crates/store", BARRIER_BLOCK, "store-file-bans");
}

#[test]
fn every_sqlcipher_file_row_fires_exactly_once_on_its_planted_use() {
    assert_every_row_fires_once("crates/sqlcipher", BARRIER_BLOCK, "sqlcipher-file-bans");
}

#[test]
fn every_client_log_sink_row_fires_exactly_once_on_its_planted_use() {
    assert_every_row_fires_once("apps/client", LOG_SINK_BLOCK, "client-log-sinks");
}
