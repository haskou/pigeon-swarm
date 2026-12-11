// SPDX-License-Identifier: AGPL-3.0-only
//! The shared clippy ban list `tools/guards/clippy-bans.toml` against the real
//! clippy, because a path that names nothing forbids nothing and says so only
//! in a warning that `-D warnings` does not turn into a failure.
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
//! - `every_recipe_row_has_no_unexpected_configuration_warning`: the same check on
//!   every other row of `just clippy` (host `-p` rows with and without `--release`, and the
//!   rows that compile for another target: wasm32, windows-msvc, darwin), where `-D warnings`
//!   does not turn the warning into a failure and the workspace row above never sees them.
//!   The rows are read from `just --show clippy` (`recipe_rows`) and each runs with exactly
//!   its own flags; this file holds no table of them (the reviewed one is `CLIPPY_ROWS` of
//!   `tools/dev/clippy-rows-selftest.sh`, which its `assert_clippy_rows_listed` compares with the recipe). A path
//!   that is unreachable only on one row is listed in `FOREIGN_ROWS` under the package and
//!   the target of that row, named exactly; any other warning, any listed path that no longer
//!   warns and any table entry that matches no row of the recipe fails. A misspelling of such
//!   a path stays red on the workspace row above.
//! - `every_member_configuration_path_names_a_known_crate`: clippy is silent on a path whose first
//!   segment is no crate, so the first segment of every path of every member file must be `std`,
//!   `core`, `alloc` or the library target of a package of `cargo metadata` (the whole locked
//!   graph, not the member closure: a forward ban may name a crate not yet a dependency).
//! - `the_repository_satisfies_the_clippy_ban_rule`: `Rule::ClippyBans` on the
//!   repository (member files, pin table, list against `Cargo.lock`).
//! - `each_file_ban_fires_exactly_once_in_the_fixture` and
//!   `every_spelling_of_a_file_mutator_is_reported`: the hand-written block of
//!   file bans in `crates/sdk/<member configuration>` against the fixture member
//!   `file-bans`, whose stubs of `pigeon_platform` and `pigeon_store` hold the
//!   item paths of the block. Whether the paths resolve in the real crates is held
//!   by the real-workspace test above and by a mutation control.
//!   The member configuration file name is taken from `LIST_PATH`.
//! - `every_sdk_clock_row_fires_on_its_planted_use` (cases 10 to 26): the clock rows of
//!   the sdk member configuration (the entries whose reason starts with the clock rule
//!   prefix, `SuspendCountingClock::start` apart), read verbatim, against the fixture
//!   member `sdk-clock`, which names the real `tokio`, `time`, `async-io` and
//!   `web-time`. Each file of `src/shapes` must report the hits of
//!   `sdk-clock-shapes.txt` (a path once per plant), and the paths of that file must be the
//!   rows, both directions. `SuspendCountingClock::start` has no plant: its three `expect` sites
//!   are its control (an unfulfilled `expect` fails clippy under `-D warnings`).
//! - `every_new_device_row_fires_exactly_once_on_its_planted_use` and
//!   `the_new_device_crate_has_no_pinned_suppression_row` (ADR 0004 section 12): every entry below
//!   the marker of the member configuration of `crates/new-device`, the clock rows apart (the
//!   test `the_new_device_clock_rows_are_the_sdk_rows_without_the_start_row` holds them: the sdk
//!   rows without the start row, a row removed and a row added each failing), the `std`
//!   file-system and process surface and `pigeon_crypto::seed::Seed` (the seed stays in the sdk) the
//!   crate may never name, read verbatim, against the fixture member `new-device`. The rows and
//!   `new-device-planted.txt` must be the same set (a deleted row fails), and each row is reported
//!   exactly once; the suppression table has no row for the crate, so no `expect` of a disallowed
//!   item can excuse a use there.
//! - `every_platform_file_row_fires_exactly_once_on_its_planted_use`,
//!   `every_store_file_row_fires_exactly_once_on_its_planted_use` and
//!   `every_sqlcipher_file_row_fires_exactly_once_on_its_planted_use` (spec section 3.15.7):
//!   the `durability barrier file bans` block of the member configuration of `crates/platform`,
//!   `crates/store` and `crates/sqlcipher` (the file mutators that only the durability barrier of
//!   `pigeon-platform` and its named sites may call, and `std::process::Command::new`; in
//!   `crates/platform` also the raw `rustix::fs` calls, in `crates/sqlcipher` also the four
//!   `rusqlite` openers the backend never calls), read verbatim between its marker lines, each entry
//!   an own method entry below the crate marker, against the fixture members `platform-file-bans`
//!   (with the stub `deps/rustix`), `store-file-bans` and `sqlcipher-file-bans` (with the stub
//!   `deps/rusqlite`). The rows and `<member>-planted.txt` must be the same set both ways, and each
//!   row is reported exactly once. The allowed sites are reviewed `expect`s of
//!   `suppression-sites.txt`, their own control; `crates/sqlcipher` has none.
//! - `the_seed_rows_read_the_same_in_every_crate_that_carries_them` and
//!   `every_seed_row_fires_exactly_once_on_its_planted_use`: the two parsers of a seed and
//!   `Account::seed` are banned in `pigeon-core`, `pigeon-sdk`, the new-device crate and
//!   `pigeon-libp2p-client`; the rows of the four files are byte-equal, and the rows of `core` are
//!   reported exactly once each on the fixture member `seed-bans`. The pinned sites are in
//!   `suppression-sites.txt`; `new-device-planted.txt` holds the three plants of the new-device
//!   copy.
//! - `every_member_holds_the_attempt_bans_right_after_the_file_bans` and
//!   `a_misplaced_or_diverging_attempt_block_is_refused`: the block of attempt bans opens on the line right
//!   after the file bans block in the seven member files that hold both, is
//!   byte-equal in all of them, and names no path twice; each refusal is shown on
//!   planted text. The two file-ban tests above read the union of both blocks.
//! - `every_spelling_of_a_randomness_ban_is_reported`: one file per spelling of a randomness item
//!   (calls, re-exports, renames, aliases, `SeedableRng` forms, macros, `include!`, every locked
//!   version) in the fixture member `rand-spellings`, each reported once as the path of
//!   `rand-spellings.txt`, both directions. `the_generator_types_and_the_type_entries_of_the_list_are_the_same_set`
//!   closes `GENERATOR_TYPES` of the key-type lint driver against the type entries, and
//!   `the_fixture_pins_are_the_versions_of_the_repository_lock` keeps the fixtures on the locked
//!   `rand`, `rand_core` and `getrandom` versions.
//!
//! The tests live in seven modules under `tests/clippy_bans/`, one responsibility each: `fixture` (the
//! harness: locations, `cargo` commands, the scratch fixture workspace, the member runners), `rows` (the
//! planted-use fixture and the rows of the recipe), `member_blocks` (the file bans and attempt bans blocks and the
//! rule on the repository), `file_bans` (the file-ban rows and the crate roots of every member path),
//! `clock_rows` (the clock rule rows of the sdk), `seed_rows` (the new-device and seed rows) and
//! `randomness` (the randomness bans and their fixtures).
//!
//! - `every_key_adapter_clock_row_fires_on_its_planted_use`: the entries below the marker of the
//!   member configuration of `crates/keys` are the four clock rows, and each fires once on a plant
//!   written into the scratch copy of the fixture member `sdk-clock`.
//!
//! Mutation controls (run by hand): one `[[ban]]` removed from the list fails
//! the first test (list, `planted.txt` and hits differ); a bumped row of
//! `REVIEWED_PINS` fails the last; an alias or a rename-key entry added to the
//! list fails the first (alias: no hit) or the parser (rename key).

#[path = "clippy_bans/clock_rows.rs"]
mod clock_rows;
#[path = "clippy_bans/file_bans.rs"]
mod file_bans;
#[path = "clippy_bans/fixture.rs"]
mod fixture;
#[path = "clippy_bans/member_blocks.rs"]
mod member_blocks;
#[path = "clippy_bans/randomness.rs"]
mod randomness;
#[path = "clippy_bans/rows.rs"]
mod rows;
#[path = "clippy_bans/seed_rows.rs"]
mod seed_rows;

/// The clock rows of the key adapter: it takes every timestamp from its caller.
const KEYS_CLOCK_ROWS: [&str; 4] = [
    "std::time::SystemTime::now",
    "std::time::Instant::now",
    "std::time::Instant::elapsed",
    "std::time::SystemTime::elapsed",
];

#[test]
fn every_key_adapter_clock_row_fires_on_its_planted_use() {
    let config =
        pigeon_guards::clippybans::parse_config(&fixture::member_configuration("crates/keys"))
            .unwrap_or_else(|problem| {
                panic!("the member configuration does not parse: {problem:?}")
            });
    let rows: Vec<(String, String)> = config
        .methods
        .own
        .iter()
        .map(|entry| (entry.path.clone(), entry.reason.clone()))
        .collect();
    let paths: Vec<&str> = rows.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, KEYS_CLOCK_ROWS, "the own method rows of crates/keys");
    assert!(
        config.types.own.is_empty(),
        "crates/keys has no own type row"
    );

    let scratch = fixture::Scratch::new("keys-clock");
    let member = scratch.workspace().join("sdk-clock");
    let plant = "use std::time::{Instant, SystemTime};\n\npub fn plants() {\n    \
                 let wall = SystemTime::now();\n    let _ = wall.elapsed();\n    \
                 let start = Instant::now();\n    let _ = start.elapsed();\n}\n";
    std::fs::write(member.join("src/keys_clock.rs"), plant).expect("write the plant");
    let lib = std::fs::read_to_string(member.join("src/lib.rs")).expect("the member library");
    std::fs::write(
        member.join("src/lib.rs"),
        format!("{lib}\npub mod keys_clock;\n"),
    )
    .expect("declare the plant");
    let (success, run, stderr) = fixture::run_member_rows(&scratch, "sdk-clock", &rows, &[]);
    assert!(success, "the linter failed on the fixture:\n{stderr}");
    assert!(
        run.config_warnings.is_empty(),
        "a row is unusable: {:?}",
        run.config_warnings
    );
    let mut reported: Vec<&str> = run
        .hits
        .iter()
        .filter(|hit| hit.file.ends_with("src/keys_clock.rs"))
        .map(|hit| hit.path.as_str())
        .collect();
    reported.sort_unstable();
    let mut expected = KEYS_CLOCK_ROWS.to_vec();
    expected.sort_unstable();
    assert_eq!(reported, expected, "each clock row fires once on its plant");
}
