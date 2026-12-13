// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of the new-device crate, read verbatim against the fixture member `new-device`: each
//! row is reported exactly once on its planted use.

use crate::clock_rows::CLOCK_ROW_PREFIX;
use crate::fixture::{
    Rows, Scratch, member_configuration, planted_paths, row_plant_problems, run_member_rows,
};
use pigeon_guards::clippybans::{Run, coverage_problems, parse_config};
use std::collections::BTreeSet;

// ---- the new-device block (ADR 0004 section 12) ----

/// The crate whose member configuration holds the block, and its package.
pub(super) const NEW_DEVICE_DIRECTORY: &str = "crates/new-device";

/// The entries below the marker of the new-device member configuration as `(methods, types)`,
/// read verbatim, the clock rows left out: they are the clock rows of the sdk
/// (`the_new_device_clock_rows_are_the_sdk_rows`), planted in `sdk-clock`.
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
