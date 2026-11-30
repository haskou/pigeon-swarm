// SPDX-License-Identifier: AGPL-3.0-only
//! The clock rule rows of the sdk member configuration, read verbatim against the fixture member
//! `sdk-clock`: each shape file reports the paths it lists, and the rows and the plants are the same
//! set both ways. The new-device crate carries the same rows minus the start row.

use crate::fixture::{
    Scratch, borrowed, fixture_root, member_configuration, member_configuration_name, prepare,
    row_plant_problems, run_clippy,
};
use crate::member_blocks::BLOCK_MEMBER_DIRECTORY;
use crate::seed_rows::NEW_DEVICE_DIRECTORY;
use pigeon_guards::clippybans::{ARRAY_KEYS, BanList, Run, parse_config, render_array};
use std::collections::BTreeSet;
use std::fs;

// ---- the clock rule rows of the sdk ----

/// What the reason of every row of the clock rule starts with.
pub(super) const CLOCK_ROW_PREFIX: &str = "clock rule: ";
/// The row that has no plant: the three reviewed `expect` sites are its control.
const START_ROW: &str = "pigeon_platform::monotonic::SuspendCountingClock::start";

/// The clock rows of a member configuration, `(methods, types)`, as `(path, reason)`.
#[derive(Clone)]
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

/// `(file stem, the path of each hit it must report, sorted)` of `sdk-clock-shapes.txt`; `path*N`
/// stands for N hits of the path.
fn clock_shapes() -> Vec<(String, Vec<String>)> {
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
            let mut paths: Vec<String> = words
                .flat_map(|word| {
                    let (path, hits) = word.split_once('*').unwrap_or((word, "1"));
                    let hits = hits
                        .parse()
                        .unwrap_or_else(|_| panic!("a hit count: {word}"));
                    vec![path.to_owned(); hits]
                })
                .collect();
            assert!(!paths.is_empty(), "a shape without a path: {line}");
            paths.sort();
            (file.to_owned(), paths)
        })
        .collect()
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
        let mut reported: Vec<String> = run
            .hits
            .iter()
            .filter(|hit| hit.package == "sdk-clock" && hit.file.ends_with(&suffix))
            .map(|hit| hit.path.clone())
            .collect();
        reported.sort();
        assert_eq!(&reported, expected, "the hits of {file}");
    }
}

/// The differences between the clock rows of the new-device crate and the clock rows of the sdk
/// without the start row, per array as `(path, reason)` sets, one line each.
fn new_device_clock_problems(sdk: &ClockRows, new_device: &ClockRows) -> Vec<String> {
    let arrays = [
        ("methods", &sdk.methods, &new_device.methods),
        ("types", &sdk.types, &new_device.types),
    ];
    let mut problems = Vec::new();
    for (array, sdk, new_device) in arrays {
        let expected: BTreeSet<&(String, String)> =
            sdk.iter().filter(|(path, _)| path != START_ROW).collect();
        let actual: BTreeSet<&(String, String)> = new_device.iter().collect();
        if actual.len() != new_device.len() {
            problems.push(format!(
                "{array}: a clock row is in the new-device crate twice"
            ));
        }
        problems.extend(expected.difference(&actual).map(|(path, _)| {
            format!("{array}: a clock row of the sdk the new-device crate lacks: {path}")
        }));
        problems.extend(actual.difference(&expected).map(|(path, _)| {
            format!("{array}: a clock row only the new-device crate has: {path}")
        }));
    }
    problems
}

#[test]
fn the_new_device_clock_rows_are_the_sdk_rows_without_the_start_row() {
    let sdk = clock_rows(BLOCK_MEMBER_DIRECTORY);
    assert!(
        sdk.paths().contains(START_ROW),
        "the start row is missing from the member configuration"
    );
    // The negative controls, on the sdk rows: a row removed from the new-device set and a row
    // added to it (the start row, which the new-device crate cannot resolve) each fail alone.
    let mut expected = sdk.clone();
    expected.methods.retain(|(path, _)| path != START_ROW);
    assert_eq!(
        new_device_clock_problems(&sdk, &expected),
        Vec::<String>::new()
    );
    let mut one_short = expected.clone();
    let (removed, _) = one_short.methods.remove(0);
    assert_eq!(
        new_device_clock_problems(&sdk, &one_short),
        [format!(
            "methods: a clock row of the sdk the new-device crate lacks: {removed}"
        )]
    );
    let mut one_more = expected.clone();
    one_more.methods.extend(
        sdk.methods
            .iter()
            .filter(|(path, _)| path == START_ROW)
            .cloned(),
    );
    assert_eq!(
        new_device_clock_problems(&sdk, &one_more),
        [format!(
            "methods: a clock row only the new-device crate has: {START_ROW}"
        )]
    );

    let problems = new_device_clock_problems(&sdk, &clock_rows(NEW_DEVICE_DIRECTORY));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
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
