// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of the new-device crate and the seed rows of `pigeon-core`, `pigeon-sdk`, the new-device
//! crate and `pigeon-libp2p-client`, read verbatim against the fixture members `new-device` and `seed-bans`: each row
//! is reported exactly once on its planted use.

use crate::clock_rows::CLOCK_ROW_PREFIX;
use crate::fixture::{
    Rows, Scratch, borrowed, fixture_root, member_configuration, member_configuration_name,
    planted_paths, prepare, row_plant_problems, run_clippy, run_member_rows,
};
use pigeon_guards::clippybans::{
    ARRAY_KEYS, BanList, Run, coverage_problems, parse_config, render_array,
};
use std::collections::BTreeSet;
use std::fs;

// ---- the new-device block (ADR 0004 section 12) ----

/// The crate whose member configuration holds the block, and its package.
pub(super) const NEW_DEVICE_DIRECTORY: &str = "crates/new-device";
const NEW_DEVICE_PACKAGE: &str = "pigeon-new-device";

/// The entries below the marker of the new-device member configuration as `(methods, types)`,
/// read verbatim, the clock rows left out: they are the clock rows of the sdk minus its start row
/// (`the_new_device_clock_rows_are_the_sdk_rows_without_the_start_row`), planted in `sdk-clock`.
/// The member has no other crate-specific entry, so every other one is a row of the block.
fn new_device_rows() -> (Rows, Rows) {
    let config = parse_config(&member_configuration(NEW_DEVICE_DIRECTORY))
        .unwrap_or_else(|problem| panic!("the member configuration does not parse: {problem:?}"));
    let own = |array: &pigeon_guards::clippybans::Array| -> Rows {
        array
            .own
            .iter()
            .filter(|entry| !entry.reason.starts_with(CLOCK_ROW_PREFIX))
            .map(|entry| (entry.path.clone(), entry.reason.clone()))
            .collect()
    };
    (own(&config.methods), own(&config.types))
}

/// The paths planted in `workspace/new-device/src/forms.rs`, one per line of the list.
fn new_device_planted() -> BTreeSet<String> {
    planted_paths("new-device-planted.txt")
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

// ---- the seed rows of pigeon-core, pigeon-sdk, new-device and libp2p-client ----

/// The three paths every seed block carries, in the order of `workspace/seed-bans/src/forms.rs`:
/// the two parsers of a seed and the accessor that lends the seed of an account. The seed block of
/// `pigeon-sdk` has a fourth entry, `DeviceAccount::seed`, that no other crate can name; its
/// control is the pinned `expect` of the provisioning writer.
const SEED_PATHS: [&str; 3] = [
    "pigeon_crypto::seed::Seed::from_provisioning",
    "pigeon_crypto::seed::Seed::parse_typed",
    "pigeon_core::account::Account::seed",
];

/// The members whose configuration carries the seed block, as folders of `crates/`.
const SEED_DIRECTORIES: [&str; 4] = ["core", "sdk", "new-device", "libp2p-client"];

/// The entries of the three seed paths in the methods array of `directory`'s member
/// configuration, read verbatim, in the order of [`SEED_PATHS`]; each is required.
fn seed_rows(directory: &str) -> Rows {
    let config = parse_config(&member_configuration(&format!("crates/{directory}")))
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
fn the_seed_rows_read_the_same_in_every_crate_that_carries_them() {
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
