// SPDX-License-Identifier: AGPL-3.0-only
//! The generated clippy blocks of `tools/guards/clippy-bans.toml` (PS-771) as
//! committed, and the negative controls of the stable-side rule on copies of
//! the real files (SL-PS771H conditions C1 and C10). The regenerate-and-compare
//! half needs the pinned nightly and runs as `just clippy-sets-check`.
//!
//! - `the_committed_blocks_satisfy_the_stable_rule`: no problem on the real
//!   list, lock, toolchain file and Dockerfile; every block is staged (a staged
//!   block bans nothing and is not coverage, C8).
//! - `a_hand_deleted_line_of_a_generated_block_fails`: AC4, first control.
//! - `a_version_bump_without_regeneration_fails`: AC4, second control, on the
//!   real lock (a locked version moves; the block, the pin table and the
//!   closure record no longer agree).
//! - `a_locked_version_without_a_block_fails` and
//!   `a_new_locked_crate_in_a_documentation_closure_fails`: C1.
//! - `another_toolchain_channel_and_another_nightly_date_fail`: the stability
//!   bound and the nightly pin are inputs of the blocks.
//! - `a_deleted_block_fails`, `deleting_every_block_of_a_package_fails`,
//!   `deleting_every_generated_table_fails`, `an_extra_block_fails` and
//!   `an_edited_item_fails`: the reviewed inventory (SL-R-PS771 item 1).
//! - `a_new_dependent_of_a_block_package_fails`,
//!   `an_applied_block_with_unread_dependents_fails` and
//!   `an_applied_std_block_is_refused_for_unread_crates_and_platform_modules`: the
//!   crates the generator does not read (item 2) and the platform modules the
//!   sysroot JSON lacks (item 4).
//! - `the_io_traits_and_instant_arithmetic_are_no_entry`: the exclusion rows
//!   (item 3) on the committed blocks.
//! - `a_feature_change_without_regeneration_fails`,
//!   `an_edited_stamp_fails`, `a_generator_change_without_regeneration_fails`
//!   and `a_missing_stamp_fails`: the inputs stamp (C2), recomputed from the
//!   real `cargo metadata --locked --offline`.

use pigeon_guards::generated::stable::{Outcome, check_text};
use pigeon_guards::generated::stamp::{Sources, resolved_metadata, tool_files};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Files {
    list: String,
    lock: String,
    toolchain: String,
    dockerfile: String,
    metadata: String,
    generator: Vec<(String, Vec<u8>)>,
}

/// `cargo metadata --locked --offline` of the real workspace, run once.
fn metadata() -> String {
    static METADATA: OnceLock<String> = OnceLock::new();
    METADATA
        .get_or_init(|| resolved_metadata(&root()).expect("cargo metadata runs"))
        .clone()
}

fn files() -> Files {
    let read = |name: &str| {
        fs::read_to_string(root().join(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
    };
    Files {
        list: read("tools/guards/clippy-bans.toml"),
        lock: read("Cargo.lock"),
        toolchain: read("rust-toolchain.toml"),
        dockerfile: read("tools/refactor/Dockerfile"),
        metadata: metadata(),
        generator: tool_files(&root()).expect("the generator files read"),
    }
}

fn outcome(files: &Files) -> Outcome {
    check_text(
        &files.list,
        &files.lock,
        &files.toolchain,
        &files.dockerfile,
        Sources {
            toolchain: &files.toolchain,
            dockerfile: &files.dockerfile,
            tool_files: Ok(files.generator.clone()),
            metadata: Ok(files.metadata.clone()),
        },
    )
    .expect("the files read")
}

#[test]
fn the_committed_blocks_satisfy_the_stable_rule() {
    let outcome = outcome(&files());
    assert!(
        outcome.problems.is_empty(),
        "{}",
        outcome.problems.join("\n")
    );
    assert!(outcome.staged > 0, "the list holds generated blocks");
    assert_eq!(
        outcome.applied, 0,
        "no block is applied before its consumer card (C8)"
    );
}

#[test]
fn a_hand_deleted_line_of_a_generated_block_fails() {
    let mut files = files();
    let start = files
        .list
        .find("    \"method ")
        .or_else(|| files.list.find("    \"trait-method "))
        .expect("an entry line");
    let end = start + files.list[start..].find('\n').expect("line end") + 1;
    files.list.replace_range(start..end, "");
    let outcome = outcome(&files);
    assert!(
        outcome
            .problems
            .iter()
            .any(|problem| problem.contains("edited by hand")),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn a_version_bump_without_regeneration_fails() {
    let mut files = files();
    let marker = "name = \"rand_core\"\nversion = \"0.9.5\"";
    assert!(
        files.lock.contains(marker),
        "the real lock holds rand_core 0.9.5"
    );
    files.lock = files
        .lock
        .replace(marker, "name = \"rand_core\"\nversion = \"0.9.6\"")
        .replace("\"rand_core 0.9.5\"", "\"rand_core 0.9.6\"");
    let outcome = outcome(&files);
    assert!(
        outcome
            .problems
            .iter()
            .any(|problem| problem.contains("rand_core") && problem.contains("0.9.5")),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn a_locked_version_without_a_block_fails() {
    let mut files = files();
    let marker = "name = \"hkdf\"\nversion = \"0.13.0\"";
    assert!(
        files.lock.contains(marker),
        "the real lock holds hkdf 0.13.0"
    );
    files.lock.push_str("\n[[package]]\nname = \"hkdf\"\nversion = \"0.14.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"00\"\n");
    files.lock = files.lock.replace("\"hkdf\",", "\"hkdf 0.13.0\",");
    let outcome = outcome(&files);
    assert!(
        outcome
            .problems
            .iter()
            .any(|problem| problem.contains("`hkdf` is locked at [0.13.0, 0.14.0]")),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn a_new_locked_crate_in_a_documentation_closure_fails() {
    let mut files = files();
    let anchor = "name = \"hkdf\"";
    let position = files.lock.find(anchor).expect("the member is locked");
    let dependencies = position
        + files.lock[position..]
            .find("dependencies = [\n")
            .expect("dependencies")
        + "dependencies = [\n".len();
    files.lock.insert_str(dependencies, " \"planted-crate\",\n");
    files.lock.push_str("\n[[package]]\nname = \"planted-crate\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"00\"\n");
    let outcome = outcome(&files);
    assert!(
        outcome
            .problems
            .iter()
            .any(|problem| problem.contains("planted-crate 0.1.0")
                && problem.contains("is locked now but was not read by the generator")),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn another_toolchain_channel_and_another_nightly_date_fail() {
    let mut files = files();
    files.toolchain = files.toolchain.replace("1.99.1", "1.99.2");
    assert!(
        outcome(&files)
            .problems
            .iter()
            .any(|problem| problem.contains("stability bound"))
    );
    let mut files = self::files();
    files.dockerfile = files
        .dockerfile
        .replace("nightly-2026-10-01", "nightly-2026-10-02");
    assert!(
        outcome(&files)
            .problems
            .iter()
            .any(|problem| problem.contains("pins 2026-10-02"))
    );
}

fn has_problem(outcome: &Outcome, needle: &str) -> bool {
    outcome
        .problems
        .iter()
        .any(|problem| problem.contains(needle))
}

#[test]
fn a_feature_change_without_regeneration_fails() {
    let mut files = files();
    let mut value: serde_json::Value = serde_json::from_str(&files.metadata).expect("json");
    let nodes = value["resolve"]["nodes"].as_array_mut().expect("nodes");
    let node = nodes
        .iter_mut()
        .find(|node| {
            node["id"]
                .as_str()
                .is_some_and(|id| id.contains("rand_core"))
        })
        .expect("a rand_core node");
    node["features"]
        .as_array_mut()
        .expect("features")
        .push("planted-feature".into());
    files.metadata = value.to_string();
    let outcome = outcome(&files);
    assert!(
        has_problem(&outcome, "a feature changed"),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn an_edited_stamp_fails() {
    let mut files = files();
    let start = files.list.find("[[generated-stamp]]").expect("the stamp");
    let at = start
        + files.list[start..]
            .find("nightly = \"")
            .expect("nightly key");
    let end = at + files.list[at..].find('\n').expect("line end");
    files
        .list
        .replace_range(at..end, "nightly = \"2026-01-01\"");
    let outcome = outcome(&files);
    assert!(
        has_problem(&outcome, "the inputs stamp says nightly"),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn a_generator_change_without_regeneration_fails() {
    let mut files = files();
    let (_, content) = files.generator.first_mut().expect("a generator file");
    content.extend_from_slice(b"\n// an edit\n");
    let outcome = outcome(&files);
    assert!(has_problem(&outcome, "tool-sha"), "{:?}", outcome.problems);
}

#[test]
fn a_missing_stamp_fails() {
    let mut files = files();
    let start = files.list.find("[[generated-stamp]]").expect("the stamp");
    // The stamp is the last table and ends with its `features` array.
    let end = start
        + files.list[start..]
            .rfind("\n]\n")
            .expect("end of the features")
        + 3;
    files.list.replace_range(start..end, "");
    let outcome = outcome(&files);
    assert!(
        has_problem(&outcome, "exactly one [[generated-stamp]]"),
        "{:?}",
        outcome.problems
    );
}

fn strings(arguments: &[&str]) -> Vec<String> {
    arguments
        .iter()
        .map(|argument| (*argument).to_owned())
        .collect()
}

#[test]
fn the_scratch_crate_of_a_documentation_package_pins_the_version_and_resolved_features() {
    use pigeon_guards::generated::cli::{Outcome, run};
    let root = root();
    let root = root.to_string_lossy();
    let outcome = run(&strings(&[
        "docs-manifest",
        "--root",
        &root,
        "--package",
        "tokio",
        "--version",
        "1.54.1",
        "--features",
        "fs,process",
    ]))
    .expect("the manifest is written");
    let Outcome::Plan(lines) = outcome else {
        panic!("a manifest");
    };
    let manifest = lines.join("\n");
    assert!(
        manifest.contains(
            "tokio_1_54_1 = { package = \"tokio\", version = \"=1.54.1\", default-features = false"
        ),
        "{manifest}"
    );
    for feature in ["\"fs\"", "\"process\"", "\"time\"", "\"sync\""] {
        assert!(manifest.contains(feature), "{feature} missing: {manifest}");
    }
    assert!(
        !manifest.contains("\"default\""),
        "default is switched off, not listed: {manifest}"
    );
    assert!(
        manifest.contains("mio_") && manifest.contains("package = \"mio\""),
        "the closure crates are pinned too, so their features match the workspace: {manifest}"
    );
}

#[test]
fn a_scratch_lock_that_resolved_another_version_than_the_repository_lock_fails() {
    use pigeon_guards::generated::cli::run;
    let scratch = std::env::temp_dir().join(format!("td-ps771-docs-lock-{}", std::process::id()));
    fs::create_dir_all(&scratch).expect("scratch");
    let lock = fs::read_to_string(root().join("Cargo.lock")).expect("the lock");
    fs::write(scratch.join("Cargo.lock"), &lock).expect("copy");
    let root_text = root();
    let root_text = root_text.to_string_lossy();
    let scratch_lock = scratch.join("Cargo.lock");
    let scratch_text = scratch_lock.to_string_lossy();
    let same = run(&strings(&[
        "docs-lock",
        "--root",
        &root_text,
        "--scratch",
        &scratch_text,
    ]));
    assert!(same.is_ok(), "{same:?}");
    fs::write(
        &scratch_lock,
        format!("{lock}\n[[package]]\nname = \"tokio\"\nversion = \"1.99.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"00\"\n"),
    )
    .expect("plant");
    let planted = run(&strings(&[
        "docs-lock",
        "--root",
        &root_text,
        "--scratch",
        &scratch_text,
    ]));
    assert!(
        planted
            .expect_err("a version the repository lock does not hold")
            .to_string()
            .contains("tokio 1.99.0"),
    );
    let _ = fs::remove_dir_all(&scratch);
}

/// The tables of `list`, each from its `[[` header to the next one.
fn tables(list: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in list.split_inclusive('\n') {
        if line.starts_with("[[") {
            found.push(String::new());
        }
        if let Some(last) = found.last_mut() {
            last.push_str(line);
        }
    }
    found
}

/// `list` without the tables for which `drop` says yes.
fn without_tables(list: &str, drop: impl Fn(&str) -> bool) -> String {
    let first = list.find("[[generated").expect("generated tables");
    let kept: String = tables(&list[first..])
        .into_iter()
        .filter(|table| !drop(table))
        .collect();
    format!("{}{kept}", &list[..first])
}

fn is_block(table: &str, id: &str) -> bool {
    table.starts_with("[[generated]]\n") && table.contains(&format!("\nid = \"{id}\"\n"))
}

fn block_of_package(table: &str, packages: &[&str]) -> bool {
    table.starts_with("[[generated]]\n")
        && packages
            .iter()
            .any(|package| table.contains(&format!("\npackage = \"{package}\"\n")))
}

#[test]
fn a_deleted_block_fails() {
    let mut files = files();
    files.list = without_tables(&files.list, |table| is_block(table, "digest-011-mac"));
    let outcome = outcome(&files);
    assert!(
        has_problem(&outcome, "reviewed block `digest-011-mac`"),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn deleting_every_block_of_a_package_fails() {
    let mut files = files();
    files.list = without_tables(&files.list, |table| {
        block_of_package(table, &["rand", "rand_core", "getrandom"])
    });
    let outcome = outcome(&files);
    for id in ["rand-09-rng", "rand-core-010-rng", "getrandom-04-functions"] {
        assert!(
            has_problem(&outcome, &format!("reviewed block `{id}`")),
            "{id}: {:?}",
            outcome.problems
        );
    }
}

#[test]
fn deleting_every_generated_table_fails() {
    let mut files = files();
    files.list = without_tables(&files.list, |_| true);
    let outcome = outcome(&files);
    assert_eq!(outcome.staged + outcome.applied, 0);
    let missing = outcome
        .problems
        .iter()
        .filter(|problem| problem.contains("is missing from the list"))
        .count();
    assert_eq!(missing, 51 + 14, "{:?}", outcome.problems);
    assert!(
        has_problem(&outcome, "exactly one [[generated-stamp]]"),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn an_extra_block_fails() {
    let mut files = files();
    let block = tables(&files.list)
        .into_iter()
        .find(|table| is_block(table, "digest-011-mac"))
        .expect("a block")
        .replace("digest-011-mac", "digest-011-extra");
    files.list.push('\n');
    files.list.push_str(&block);
    let outcome = outcome(&files);
    assert!(
        has_problem(
            &outcome,
            "block `digest-011-extra` is not in the reviewed inventory"
        ),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn an_edited_item_fails() {
    let mut files = files();
    files.list = files
        .list
        .replacen("item = \"digest::Mac\"", "item = \"digest::Update\"", 1);
    let outcome = outcome(&files);
    assert!(
        has_problem(
            &outcome,
            "`item` is `digest::Update` but the reviewed inventory says `digest::Mac`"
        ),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn a_new_dependent_of_a_block_package_fails() {
    let mut files = files();
    files.lock.push_str("\n[[package]]\nname = \"planted-extension\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"00\"\ndependencies = [\n \"rand_core 0.10.1\",\n]\n");
    let outcome = outcome(&files);
    assert!(
        has_problem(
            &outcome,
            "`planted-extension 0.1.0 crates.io` depends on `rand_core` now"
        ),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn an_applied_block_with_unread_dependents_fails() {
    let mut files = files();
    files.list = files
        .list
        .replacen("\napplies-to = \"none\"\n", "\napplies-to = \"all\"\n", 1);
    let outcome = outcome(&files);
    assert_eq!(outcome.applied, 1);
    assert!(
        has_problem(&outcome, "`applies-to = \"all\"` while"),
        "{:?}",
        outcome.problems
    );
    assert!(
        has_problem(&outcome, "the readers store holds no document of them"),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn an_applied_std_block_is_refused_for_unread_crates_and_platform_modules() {
    let mut files = files();
    let start = files
        .list
        .find("id = \"std-fs\"")
        .expect("the std-fs block");
    let applies = start
        + files.list[start..]
            .find("applies-to = \"none\"")
            .expect("staged");
    files.list.replace_range(
        applies..applies + "applies-to = \"none\"".len(),
        "applies-to = \"all\"",
    );
    let outcome = outcome(&files);
    assert!(
        has_problem(
            &outcome,
            "block `std-fs`: `applies-to = \"all\"` while the sysroot JSON has no source for std::os::android"
        ),
        "{:?}",
        outcome.problems
    );
    assert!(
        has_problem(&outcome, "block `std-fs`: `applies-to = \"all\"` while ")
            && has_problem(&outcome, "locked crates that could add a method"),
        "{:?}",
        outcome.problems
    );
}

fn entries_of(list: &str, id: &str) -> Vec<String> {
    let table = tables(list)
        .into_iter()
        .find(|table| is_block(table, id))
        .unwrap_or_else(|| panic!("block {id}"));
    table
        .lines()
        .filter(|line| line.starts_with("    \""))
        .map(|line| {
            line.trim()
                .trim_end_matches(',')
                .trim_matches('"')
                .to_owned()
        })
        .collect()
}

#[test]
fn the_io_traits_and_instant_arithmetic_are_no_entry() {
    let list = files().list;
    for id in ["std-fs", "std-os-unix-fs", "std-os-windows-fs", "tokio-fs"] {
        let io: Vec<String> = entries_of(&list, id)
            .into_iter()
            .filter(|entry| {
                ["alloc::io::", "core::io::", "std::io::", "tokio::io::"]
                    .iter()
                    .any(|prefix| {
                        entry
                            .split(' ')
                            .nth(1)
                            .is_some_and(|path| path.starts_with(prefix))
                    })
            })
            .collect();
        assert!(
            io.is_empty(),
            "{id} bans the io traits for every implementor: {io:?}"
        );
    }
    for id in ["std-instant", "tokio-instant"] {
        let arithmetic: Vec<String> = entries_of(&list, id)
            .into_iter()
            .filter(|entry| entry.contains(" core::ops::"))
            .collect();
        assert!(arithmetic.is_empty(), "{id}: {arithmetic:?}");
    }
}

#[test]
fn a_std_block_records_the_platform_modules_the_sysroot_json_lacks() {
    let list = files().list;
    let table = tables(&list)
        .into_iter()
        .find(|table| is_block(table, "std-fs"))
        .expect("std-fs");
    for module in ["std::os::android", "std::os::ios", "std::os::macos"] {
        assert!(
            table.contains(module),
            "{module} is not in the sysroot JSON: {table}"
        );
    }
    let tokio = tables(&list)
        .into_iter()
        .find(|table| is_block(table, "tokio-fs"))
        .expect("tokio-fs");
    assert!(
        tokio.contains("unsourced = \"none\""),
        "package blocks are documented per triple"
    );
}

#[test]
fn the_checksum_of_a_block_is_a_sha256() {
    let list = files().list;
    for table in tables(&list)
        .iter()
        .filter(|table| table.starts_with("[[generated]]"))
    {
        assert!(table.contains("checksum = \"sha256:"), "{table}");
    }
}

#[test]
fn a_staged_block_applied_without_its_inventory_row_fails() {
    let mut files = files();
    files.list = files
        .list
        .replacen("\napplies-to = \"none\"\n", "\napplies-to = \"all\"\n", 1);
    let outcome = outcome(&files);
    assert!(
        has_problem(
            &outcome,
            "`applies-to` is `all` but the reviewed inventory says `none`"
        ),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn replacing_an_entry_by_another_valid_line_fails_the_checksum() {
    let mut files = files();
    let start = files
        .list
        .find("    \"trait-method ")
        .expect("a trait-method entry");
    let end = start + files.list[start..].find("\",\n").expect("line end");
    files.list.insert(end, 'x');
    let outcome = outcome(&files);
    assert!(
        has_problem(&outcome, "edited by hand"),
        "the count is unchanged, only the checksum can see it: {:?}",
        outcome.problems
    );
    assert!(
        !has_problem(&outcome, "malformed entry"),
        "the replacement is a valid entry line: {:?}",
        outcome.problems
    );
}

/// The reach selectors (PS-793): `returning` and `taking-bound` blocks that
/// read the closure of a workspace member through the readers store.
const REACH_BLOCKS: [&str; 7] = [
    "sdk-returning-std-instant",
    "sdk-returning-tokio-instant",
    "node-taking-rand-core-06-rngcore",
    "node-taking-rand-core-09-rngcore",
    "node-taking-rand-core-09-tryrngcore",
    "node-taking-rand-core-010-rng",
    "node-taking-rand-core-010-tryrng",
];

fn set_applies_to_all(list: &mut String, id: &str) {
    let start = list.find(&format!("id = \"{id}\"")).expect("the block");
    let applies = start + list[start..].find("applies-to = \"none\"").expect("staged");
    list.replace_range(
        applies..applies + "applies-to = \"none\"".len(),
        "applies-to = \"all\"",
    );
}

#[test]
fn the_reach_blocks_list_what_the_closure_of_the_member_holds() {
    let list = files().list;
    let instant = entries_of(&list, "sdk-returning-std-instant");
    assert!(
        instant.contains(&"method std::time::Instant::now".to_owned()),
        "{instant:?}"
    );
    assert!(
        entries_of(&list, "sdk-returning-tokio-instant")
            .contains(&"method tokio::time::Sleep::deadline".to_owned()),
        "a function of tokio that hands out an Instant it did not take"
    );
    assert!(
        entries_of(&list, "node-taking-rand-core-06-rngcore")
            .contains(&"method password_hash::SaltString::generate".to_owned()),
        "a dependency function that takes a generator"
    );
}

#[test]
fn a_hand_deleted_line_of_a_reach_block_fails_the_checksum() {
    for id in REACH_BLOCKS {
        let mut files = files();
        let start = files.list.find(&format!("id = \"{id}\"")).expect("block");
        let line = start + files.list[start..].find("\n    \"").expect("an entry") + 1;
        let end = line + files.list[line..].find('\n').expect("line end") + 1;
        files.list.replace_range(line..end, "");
        assert!(
            has_problem(&outcome(&files), "edited by hand"),
            "{id}: a deleted line must be caught"
        );
    }
}

#[test]
fn a_deleted_reach_block_fails_the_inventory() {
    for id in REACH_BLOCKS {
        let mut files = files();
        files.list = without_tables(&files.list, |table| is_block(table, id));
        assert!(
            has_problem(&outcome(&files), &format!("reviewed block `{id}`")),
            "{id}: a deleted block bans nothing"
        );
    }
}

#[test]
fn an_applied_reach_block_is_refused_while_a_crate_of_its_closure_is_unread() {
    // The two rand_core 0.10 blocks also list paths the hand-written bans name (the generator-taking
    // functions of the D5 (c) list), and the rand_core 0.9 `RngCore` block lists eleven libsignal
    // functions that take a generator and a libsignal key type, which the generated key bans of
    // PS-785 already name (`KeyPair::generate`, `PrivateKey::calculate_signature`, ...): applying
    // any of them is refused until the consumer card removes the duplicate lines, which is what
    // `check_unique_paths` guards.
    let overlapping = [
        "node-taking-rand-core-09-rngcore",
        "node-taking-rand-core-010-rng",
        "node-taking-rand-core-010-tryrng",
    ];
    for id in REACH_BLOCKS.iter().filter(|id| !overlapping.contains(id)) {
        let mut files = files();
        set_applies_to_all(&mut files.list, id);
        let outcome = outcome(&files);
        assert!(
            has_problem(
                &outcome,
                &format!("block `{id}`: `applies-to = \"all\"` while ")
            ) && has_problem(&outcome, "the readers store holds no document of them"),
            "{id}: {:?}",
            outcome.problems
        );
    }
    for id in overlapping {
        let mut files = files();
        set_applies_to_all(&mut files.list, id);
        let refused = check_text(
            &files.list,
            &files.lock,
            &files.toolchain,
            &files.dockerfile,
            Sources {
                toolchain: &files.toolchain,
                dockerfile: &files.dockerfile,
                tool_files: Ok(files.generator.clone()),
                metadata: Ok(files.metadata.clone()),
            },
        )
        .expect_err("a path listed by a hand ban and by an applied block is refused");
        assert!(refused.contains("is listed twice"), "{id}: {refused}");
    }
}

#[test]
fn a_std_reach_block_edited_to_unsourced_none_fails_without_a_regeneration() {
    let mut files = files();
    let start = files
        .list
        .find("id = \"sdk-returning-std-instant\"")
        .expect("block");
    let key = start + files.list[start..].find("unsourced = \"").expect("key");
    let end = key + files.list[key..].find('\n').expect("end of line");
    assert!(
        !files.list[key..end].contains("\"none\""),
        "the committed block records the platform modules the sysroot JSON lacks"
    );
    files.list.replace_range(key..end, "unsourced = \"none\"");
    let outcome = outcome(&files);
    assert!(
        has_problem(&outcome, "block `sdk-returning-std-instant`")
            && has_problem(&outcome, "unsourced"),
        "{:?}",
        outcome.problems
    );
}

#[test]
fn a_reach_block_over_the_wrong_closure_table_fails() {
    let mut files = files();
    let start = files
        .list
        .find("id = \"sdk-returning-tokio-instant\"")
        .expect("block");
    let member = start
        + files.list[start..]
            .find("member = \"closure-pigeon-sdk\"")
            .expect("member");
    files.list.replace_range(
        member..member + "member = \"closure-pigeon-sdk\"".len(),
        "member = \"docs-tokio-1-54-1\"",
    );
    let outcome = outcome(&files);
    assert!(
        has_problem(&outcome, "reads the closure table `docs-tokio-1-54-1`"),
        "{:?}",
        outcome.problems
    );
}
