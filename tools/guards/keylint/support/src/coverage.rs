// SPDX-License-Identifier: AGPL-3.0-only
//! Unit coverage (SL-PS799 holder, FAIL CLOSED): every workspace member times every target (library,
//! binaries, tests including the library compiled with `--test`, benches, examples, build scripts)
//! must file a report in a fresh directory for each feature set. Cargo skips a unit it considers
//! fresh and then never starts the driver; a missing report is therefore a failure, not a pass.

use crate::report::{AdapterSites, UnitReport};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Which features a `cargo check` run enables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureMode {
    /// `--all-features`: every feature of every member.
    All,
    /// No feature flag: each member's `default` feature and what it enables. The run is still unified: it
    /// builds the dev units, and a member's dev-dependency on itself (`pigeon-crypto` with `test-support`)
    /// switches that feature on, so the run does not compile `cfg(not(feature = "test-support"))` (PS-964).
    Default,
}

/// A unit the driver must have analysed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExpectedUnit {
    /// Cargo package name.
    pub package: String,
    /// Entry file relative to the package.
    pub entry: String,
    /// Compiled with `--test` (`Some(true)`), without it (`Some(false)`), or either way (`None`).
    pub test: Option<bool>,
    /// The target needs a feature that this mode does not switch on for its own package. Another
    /// workspace member can still enable that feature (cargo unifies features across a workspace
    /// build), so the unit may or may not be compiled: it is never required to report, but when it
    /// does report, the report is checked like any other.
    pub optional: bool,
}

/// Why the expected set could not be computed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoverageError {
    /// The metadata text is not the JSON `cargo metadata` prints.
    #[error("cargo metadata output is malformed: {0}")]
    Metadata(String),
    /// The unit graph text is not the JSON `cargo check --unit-graph` prints, or holds a unit this
    /// helper cannot judge (`unit_graph`).
    #[error("cargo unit graph is not usable: {0}")]
    Graph(String),
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, CoverageError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| CoverageError::Metadata(format!("missing string `{key}`")))
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, CoverageError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| CoverageError::Metadata(format!("missing array `{key}`")))
}

/// The features a package has switched on in `mode`.
fn enabled_features(package: &Value, mode: FeatureMode) -> Result<BTreeSet<String>, CoverageError> {
    let table = package
        .get("features")
        .and_then(Value::as_object)
        .ok_or_else(|| CoverageError::Metadata("missing object `features`".to_owned()))?;
    if mode == FeatureMode::All {
        return Ok(table.keys().cloned().collect());
    }
    let mut enabled = BTreeSet::new();
    let mut pending = vec!["default".to_owned()];
    while let Some(name) = pending.pop() {
        let Some(members) = table.get(&name).and_then(Value::as_array) else {
            continue;
        };
        if !enabled.insert(name) {
            continue;
        }
        for member in members.iter().filter_map(Value::as_str) {
            if !member.contains('/') && !member.starts_with("dep:") {
                pending.push(member.to_owned());
            }
        }
    }
    Ok(enabled)
}

/// The modes a target of this kind is compiled in by `cargo check --all-targets`: the normal one,
/// plus the `--test` one when the target has a harness (`test = true`). A test or bench is either a
/// harness (`--test`) or, with `harness = false`, an ordinary binary, and `cargo metadata` does not say
/// which, so it must report in one of the two modes.
fn modes(kind: &str, test_harness: bool) -> Vec<Option<bool>> {
    match kind {
        "test" | "bench" => vec![None],
        "custom-build" => vec![Some(false)],
        _ if test_harness => vec![Some(false), Some(true)],
        _ => vec![Some(false)],
    }
}

/// A workspace member as `cargo metadata` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemberPackage {
    /// Cargo package name.
    pub(crate) name: String,
    /// The folder of the manifest, with its trailing `/`: the base of every entry path.
    pub(crate) root: String,
}

/// The workspace members of `metadata` (the output of `cargo metadata --no-deps`), by package id. The id
/// is the one a unit graph names its packages by, so the two texts are joined on it, never on a name.
pub(crate) fn member_packages(
    metadata: &str,
) -> Result<BTreeMap<String, MemberPackage>, CoverageError> {
    let document: Value = serde_json::from_str(metadata)
        .map_err(|error| CoverageError::Metadata(error.to_string()))?;
    let members: BTreeSet<&str> = array(&document, "workspace_members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut found = BTreeMap::new();
    for package in array(&document, "packages")? {
        let id = text(package, "id")?;
        if !members.contains(id) {
            continue;
        }
        let manifest = text(package, "manifest_path")?;
        let root = manifest
            .strip_suffix("Cargo.toml")
            .ok_or_else(|| CoverageError::Metadata(format!("manifest path `{manifest}`")))?;
        found.insert(
            id.to_owned(),
            MemberPackage {
                name: text(package, "name")?.to_owned(),
                root: root.to_owned(),
            },
        );
    }
    Ok(found)
}

/// The names of the workspace members in `metadata` (the output of `cargo metadata --no-deps`), sorted.
///
/// # Errors
/// The metadata is not the expected shape.
pub fn member_names(metadata: &str) -> Result<Vec<String>, CoverageError> {
    let names: BTreeSet<String> = member_packages(metadata)?
        .into_values()
        .map(|member| member.name)
        .collect();
    Ok(names.into_iter().collect())
}

/// The units `cargo check --workspace --all-targets` compiles for the workspace members in `metadata`
/// (the output of `cargo metadata --no-deps --format-version 1`).
///
/// # Errors
/// The metadata is not the expected shape.
pub fn expected_units(
    metadata: &str,
    mode: FeatureMode,
) -> Result<BTreeSet<ExpectedUnit>, CoverageError> {
    let document: Value = serde_json::from_str(metadata)
        .map_err(|error| CoverageError::Metadata(error.to_string()))?;
    let members: BTreeSet<&str> = array(&document, "workspace_members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut units = BTreeSet::new();
    for package in array(&document, "packages")? {
        if !members.contains(text(package, "id")?) {
            continue;
        }
        let name = text(package, "name")?;
        let manifest = text(package, "manifest_path")?;
        let root = manifest
            .strip_suffix("Cargo.toml")
            .ok_or_else(|| CoverageError::Metadata(format!("manifest path `{manifest}`")))?;
        let features = enabled_features(package, mode)?;
        for target in array(package, "targets")? {
            let required = target.get("required-features").and_then(Value::as_array);
            let satisfied = required.is_none_or(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .all(|feature| features.contains(feature))
            });
            let source = text(target, "src_path")?;
            let entry = source.strip_prefix(root).ok_or_else(|| {
                CoverageError::Metadata(format!("target `{source}` is outside `{root}`"))
            })?;
            let kind = array(target, "kind")?
                .first()
                .and_then(Value::as_str)
                .ok_or_else(|| CoverageError::Metadata("empty kind".to_owned()))?;
            let harness = target.get("test").and_then(Value::as_bool).unwrap_or(false);
            for test in modes(kind, harness) {
                units.insert(ExpectedUnit {
                    package: name.to_owned(),
                    entry: entry.to_owned(),
                    test,
                    optional: !satisfied,
                });
            }
        }
    }
    Ok(units)
}

/// Compares the expected units with the reports. Returns one line per problem: a unit that never
/// reported (a cargo freshness skip, or a target the driver did not see), a report for a unit nobody
/// expected (the mapping is out of date), and any report that holds violations.
#[must_use]
pub fn problems(expected: &BTreeSet<ExpectedUnit>, reports: &[UnitReport]) -> Vec<String> {
    let satisfies = |unit: &ExpectedUnit, report: &UnitReport| {
        unit.package == report.package
            && unit.entry == report.entry
            && unit.test.is_none_or(|test| test == report.test)
    };
    let mode = |test: Option<bool>| match test {
        Some(true) => "test",
        Some(false) => "normal",
        None => "either",
    };
    let mut lines = Vec::new();
    for unit in expected.iter().filter(|unit| !unit.optional) {
        if !reports.iter().any(|report| satisfies(unit, report)) {
            lines.push(format!(
                "missing report: {} {} ({}); cargo skipped it or the driver never ran",
                unit.package,
                unit.entry,
                mode(unit.test)
            ));
        }
    }
    for report in reports {
        if !expected.iter().any(|unit| satisfies(unit, report)) {
            let seen = Some(report.test);
            lines.push(format!(
                "unexpected report: {} {} ({}); no such target in the metadata",
                report.package,
                report.entry,
                mode(seen)
            ));
        }
    }
    for report in reports.iter().filter(|report| report.violations > 0) {
        lines.push(format!(
            "{} violations in {} {}",
            report.violations, report.package, report.entry
        ));
    }
    lines
}

/// The macro invocations of `src/keys` that no unit's expansion data accounts for. Every file of the
/// adapter is parsed with the compiler's parser whatever its `cfg` (so a branch only some units compile is
/// listed), and the expansions the compiler recorded in each unit are listed by call site; the union of
/// the units must contain every parsed invocation. One missing is a macro the def-site check never saw:
/// the expansion data is incomplete or the invocation sits in a branch no analysed unit compiles, and
/// either way the adapter is not vouched for.
///
/// `reports` are the reports of every analysed feature set together. No report of the adapter unit at
/// all, or one that parsed nothing, is a problem too: a check that read no input would pass anything.
#[must_use]
pub fn adapter_site_problems(reports: &[UnitReport]) -> Vec<String> {
    let adapter: Vec<&AdapterSites> = reports
        .iter()
        .filter_map(|report| report.adapter.as_ref())
        .collect();
    if adapter.is_empty() {
        return vec![
            "no report of the key adapter unit: the macro coverage cannot be judged".to_owned(),
        ];
    }
    let seen: BTreeSet<&str> = adapter
        .iter()
        .flat_map(|sites| sites.seen.iter().map(String::as_str))
        .collect();
    let parsed: BTreeSet<&str> = adapter
        .iter()
        .flat_map(|sites| sites.parsed.iter().map(String::as_str))
        .collect();
    if parsed.is_empty() {
        return vec![
            "the parser found no macro invocation in src/keys: it read nothing".to_owned(),
        ];
    }
    parsed
        .difference(&seen)
        .map(|site| {
            format!(
                "macro invocation at src/keys/{site} is in no unit's expansion data (compiled by no analysed unit, or the compiler data is incomplete)"
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const METADATA: &str = r#"{
      "workspace_members": ["p1", "p2"],
      "packages": [
        {"id": "p1", "name": "pigeon-crypto", "manifest_path": "/w/crates/crypto/Cargo.toml",
         "features": {"default": ["std"], "std": [], "extra": ["std"], "lint": []},
         "targets": [
           {"kind": ["lib"], "src_path": "/w/crates/crypto/src/lib.rs", "test": true},
           {"kind": ["test"], "src_path": "/w/crates/crypto/tests/it.rs", "test": true},
           {"kind": ["bench"], "src_path": "/w/crates/crypto/benches/b.rs", "test": false},
           {"kind": ["example"], "src_path": "/w/crates/crypto/examples/e.rs", "test": false, "required-features": ["lint"]},
           {"kind": ["custom-build"], "src_path": "/w/crates/crypto/build.rs", "test": false}
         ]},
        {"id": "p2", "name": "pigeon-cli", "manifest_path": "/w/crates/cli/Cargo.toml", "features": {},
         "targets": [{"kind": ["bin"], "src_path": "/w/crates/cli/src/main.rs", "test": true}]},
        {"id": "dep", "name": "serde", "manifest_path": "/r/serde/Cargo.toml", "features": {},
         "targets": [{"kind": ["lib"], "src_path": "/r/serde/src/lib.rs", "test": true}]}
      ]
    }"#;

    fn unit(package: &str, entry: &str, test: bool) -> ExpectedUnit {
        ExpectedUnit {
            package: package.to_owned(),
            entry: entry.to_owned(),
            test: Some(test),
            optional: false,
        }
    }

    fn either(package: &str, entry: &str) -> ExpectedUnit {
        ExpectedUnit {
            package: package.to_owned(),
            entry: entry.to_owned(),
            test: None,
            optional: false,
        }
    }

    #[test]
    fn a_library_with_a_harness_is_two_units_and_a_bench_one_unit_in_either_mode() {
        let units = expected_units(METADATA, FeatureMode::All).expect("metadata");
        assert!(units.contains(&unit("pigeon-crypto", "src/lib.rs", false)));
        assert!(units.contains(&unit("pigeon-crypto", "src/lib.rs", true)));
        assert!(units.contains(&either("pigeon-crypto", "benches/b.rs")));
        assert!(units.contains(&either("pigeon-crypto", "tests/it.rs")));
        assert!(units.contains(&unit("pigeon-crypto", "build.rs", false)));
        assert!(units.contains(&unit("pigeon-cli", "src/main.rs", false)));
        assert!(units.contains(&unit("pigeon-cli", "src/main.rs", true)));
    }

    #[test]
    fn a_dependency_outside_the_workspace_is_not_expected() {
        let units = expected_units(METADATA, FeatureMode::All).expect("metadata");
        assert!(units.iter().all(|expected| expected.package != "serde"));
    }

    #[test]
    fn an_example_with_required_features_is_required_only_when_they_are_enabled() {
        let all = expected_units(METADATA, FeatureMode::All).expect("metadata");
        let default = expected_units(METADATA, FeatureMode::Default).expect("metadata");
        assert!(all.contains(&unit("pigeon-crypto", "examples/e.rs", false)));
        let gated = default
            .iter()
            .find(|expected| expected.entry == "examples/e.rs")
            .expect("gated example is listed");
        assert!(gated.optional);
    }

    #[test]
    fn a_target_whose_features_are_enabled_must_report() {
        let units = expected_units(METADATA, FeatureMode::All).expect("metadata");
        let lines = problems(&units, &[]);
        assert!(lines.iter().any(|line| line.contains("examples/e.rs")));
        let default = expected_units(METADATA, FeatureMode::Default).expect("metadata");
        let silent = problems(&default, &[]);
        assert!(!silent.iter().any(|line| line.contains("examples/e.rs")));
        assert!(silent.iter().any(|line| line.contains("tests/it.rs")));
    }

    #[test]
    fn a_gated_unit_may_report_or_stay_silent_but_its_violations_count() {
        let expected: BTreeSet<ExpectedUnit> = [ExpectedUnit {
            optional: true,
            ..unit("a", "examples/e.rs", false)
        }]
        .into();
        assert_eq!(problems(&expected, &[]), Vec::<String>::new());
        assert_eq!(
            problems(&expected, &[report("a", "examples/e.rs", false, 0)]),
            Vec::<String>::new()
        );
        assert_eq!(
            problems(&expected, &[report("a", "examples/e.rs", false, 1)]),
            ["1 violations in a examples/e.rs"]
        );
    }

    #[test]
    fn member_names_lists_only_workspace_members_sorted() {
        let names = member_names(METADATA).expect("metadata");
        assert_eq!(names, ["pigeon-cli", "pigeon-crypto"]);
    }

    #[test]
    fn malformed_metadata_is_refused() {
        assert!(expected_units("{}", FeatureMode::All).is_err());
        assert!(expected_units("not json", FeatureMode::All).is_err());
    }

    fn report(package: &str, entry: &str, test: bool, violations: u32) -> UnitReport {
        UnitReport {
            package: package.to_owned(),
            entry: entry.to_owned(),
            test,
            crate_name: "c".to_owned(),
            features: Vec::new(),
            violations,
            adapter: None,
            suppressions: crate::suppressions::SuppressionSection::empty("", ""),
            macros: crate::macro_origin::MacroSection::empty(""),
            random: crate::random_report::RandomSection::default(),
        }
    }

    #[test]
    fn a_unit_that_never_reported_is_a_problem() {
        let expected: BTreeSet<ExpectedUnit> = [
            unit("a", "src/lib.rs", false),
            unit("a", "src/lib.rs", true),
        ]
        .into();
        let lines = problems(&expected, &[report("a", "src/lib.rs", false, 0)]);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("missing report: a src/lib.rs (test)"));
    }

    #[test]
    fn a_report_nobody_expected_is_a_problem() {
        let expected: BTreeSet<ExpectedUnit> = [unit("a", "src/lib.rs", false)].into();
        let lines = problems(
            &expected,
            &[
                report("a", "src/lib.rs", false, 0),
                report("b", "src/lib.rs", false, 0),
            ],
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("unexpected report: b"));
    }

    #[test]
    fn a_report_with_violations_is_a_problem_even_when_complete() {
        let expected: BTreeSet<ExpectedUnit> = [unit("a", "src/lib.rs", false)].into();
        let lines = problems(&expected, &[report("a", "src/lib.rs", false, 2)]);
        assert_eq!(lines, ["2 violations in a src/lib.rs"]);
    }

    #[test]
    fn full_coverage_without_violations_has_no_problem() {
        let expected: BTreeSet<ExpectedUnit> = [unit("a", "src/lib.rs", false)].into();
        assert_eq!(
            problems(&expected, &[report("a", "src/lib.rs", false, 0)]),
            Vec::<String>::new()
        );
    }
}

#[cfg(test)]
mod either_mode_tests {
    use super::*;

    fn report(entry: &str, test: bool) -> UnitReport {
        UnitReport {
            package: "a".to_owned(),
            entry: entry.to_owned(),
            test,
            crate_name: "c".to_owned(),
            features: Vec::new(),
            violations: 0,
            adapter: None,
            suppressions: crate::suppressions::SuppressionSection::empty("", ""),
            macros: crate::macro_origin::MacroSection::empty(""),
            random: crate::random_report::RandomSection::default(),
        }
    }

    #[test]
    fn a_bench_may_report_as_a_harness_or_as_a_plain_binary() {
        let expected: BTreeSet<ExpectedUnit> = [ExpectedUnit {
            package: "a".to_owned(),
            entry: "benches/b.rs".to_owned(),
            test: None,
            optional: false,
        }]
        .into();
        assert_eq!(
            problems(&expected, &[report("benches/b.rs", true)]),
            Vec::<String>::new()
        );
        assert_eq!(
            problems(&expected, &[report("benches/b.rs", false)]),
            Vec::<String>::new()
        );
        assert_eq!(problems(&expected, &[]).len(), 1);
    }
}

#[cfg(test)]
mod adapter_site_tests {
    use super::*;

    fn with_sites(parsed: &[&str], seen: &[&str]) -> UnitReport {
        UnitReport {
            package: "pigeon-crypto".to_owned(),
            entry: "src/lib.rs".to_owned(),
            test: false,
            crate_name: "pigeon_crypto".to_owned(),
            features: Vec::new(),
            violations: 0,
            adapter: Some(AdapterSites {
                parsed: parsed.iter().map(|site| (*site).to_owned()).collect(),
                seen: seen.iter().map(|site| (*site).to_owned()).collect(),
            }),
            suppressions: crate::suppressions::SuppressionSection::empty("", ""),
            macros: crate::macro_origin::MacroSection::empty(""),
            random: crate::random_report::RandomSection::default(),
        }
    }

    #[test]
    fn every_parsed_invocation_seen_by_some_unit_passes() {
        let lib = with_sites(&["a.rs:1-9", "b.rs:2-5"], &["a.rs:1-9"]);
        let test = with_sites(&["a.rs:1-9", "b.rs:2-5"], &["b.rs:2-5", "a.rs:1-9"]);
        assert_eq!(adapter_site_problems(&[lib, test]), Vec::<String>::new());
    }

    #[test]
    fn a_parsed_invocation_no_unit_saw_is_a_problem() {
        let lib = with_sites(&["a.rs:1-9", "b.rs:2-5"], &["a.rs:1-9"]);
        let problems = adapter_site_problems(&[lib]);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("b.rs:2-5"));
    }

    #[test]
    fn no_adapter_report_and_a_parser_that_read_nothing_are_problems() {
        assert_eq!(adapter_site_problems(&[]).len(), 1);
        let outside = UnitReport {
            adapter: None,
            ..with_sites(&[], &[])
        };
        assert_eq!(adapter_site_problems(&[outside]).len(), 1);
        assert_eq!(
            adapter_site_problems(&[with_sites(&[], &["a.rs:1-2"])]).len(),
            1
        );
    }
}
