// SPDX-License-Identifier: AGPL-3.0-only
//! The clock rule rows of the sdk member configuration, read verbatim against the fixture member
//! `sdk-clock`: each shape file reports the paths it lists, and the rows and the plants are the same
//! set both ways.

use crate::fixture::{
    Scratch, borrowed, fixture_root, member_configuration, member_configuration_name, prepare,
    row_plant_problems, run_clippy,
};
use crate::member_blocks::BLOCK_MEMBER_DIRECTORY;
use pigeon_guards::clippybans::{ARRAY_KEYS, BanList, Run, parse_config, render_array};
use std::collections::BTreeSet;
use std::fs;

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
