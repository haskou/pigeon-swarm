// SPDX-License-Identifier: AGPL-3.0-only
//! The unit graphs of a card run of the key-type lint (SL-HOLD-SPEED2 items 3 and 4, spec section 2.2): the
//! part of the workspace a run judges, the parity check between a package subset and the whole workspace,
//! and what a subset run must have analysed.
//!
//! A card run checks `cargo check -p <selected packages>` instead of `--workspace`. That judges the same
//! code only when cargo builds every unit of the subset exactly as the whole-workspace run builds it, with
//! the same features and the same dependencies: `cargo check -p` unifies features over the selected
//! packages alone, so a feature that an unselected member turns on in a shared dependency would be off, and
//! a type or macro behind that feature would change what the driver sees. The run therefore asks cargo for
//! both unit graphs (`cargo check --unit-graph`, nightly), under workspace feature unification, and
//! judges the subset only when every unit and every dependency edge of the subset graph is in the full one
//! ([`parity_problems`]). The graphs are compared as text, never by package name.

use crate::coverage::{CoverageError, ExpectedUnit, member_packages};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The part of the workspace a run of the lint judges. The gate judges all of it; a card run judges the
/// packages the changed files select (the changed members and their reverse dependencies), and defers what
/// no selected package can have changed to the gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunScope {
    /// Every package: the gate, and any run whose caller named no package.
    Whole,
    /// Only these packages (never empty: [`RunScope::of`] turns no name into [`RunScope::Whole`]).
    Packages(BTreeSet<String>),
}

impl RunScope {
    /// The scope of the package names a caller passed; no name at all is the whole workspace.
    #[must_use]
    pub fn of(names: impl IntoIterator<Item = String>) -> Self {
        let packages: BTreeSet<String> = names.into_iter().collect();
        if packages.is_empty() {
            Self::Whole
        } else {
            Self::Packages(packages)
        }
    }

    /// Whether the rows, runs and stale-row checks of `package` belong to this run.
    #[must_use]
    pub fn judges(&self, package: &str) -> bool {
        match self {
            Self::Whole => true,
            Self::Packages(packages) => packages.contains(package),
        }
    }

    /// Whether this run judges the whole workspace (the only run that may call a row stale for a
    /// reason that no package owns).
    #[must_use]
    pub fn is_whole(&self) -> bool {
        matches!(self, Self::Whole)
    }
}

/// A unit and its dependencies, each as the unit text and the rest of the dependency entry.
type Edge<'a> = (&'a str, Vec<(&'a str, &'a str)>);

/// One unit of a graph: what cargo compiles, once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unit {
    /// The package id, as `cargo metadata` names it.
    package_id: String,
    /// The unit without its dependencies, as canonical JSON text: package, target, profile, platform, mode
    /// and features, compared exactly.
    key: String,
    /// `check`, `build`, `run-custom-build`, ...
    mode: String,
    /// The first kind of the target (`lib`, `bin`, `test`, `custom-build`, ...).
    kind: String,
    /// The entry file of the target, as cargo prints it (absolute).
    source: String,
    /// The dependencies: the index of the unit and the rest of the entry (extern name, flags).
    dependencies: Vec<(usize, String)>,
}

/// The parsed output of `cargo check --unit-graph -Zunstable-options`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitGraph {
    units: Vec<Unit>,
}

fn graph_error(message: &str) -> CoverageError {
    CoverageError::Graph(message.to_owned())
}

fn text_of<'a>(value: &'a Value, key: &str) -> Result<&'a str, CoverageError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| CoverageError::Graph(format!("missing string `{key}`")))
}

fn first_kind(target: &Value) -> Result<&str, CoverageError> {
    target
        .get("kind")
        .and_then(Value::as_array)
        .and_then(|kinds| kinds.first())
        .and_then(Value::as_str)
        .ok_or_else(|| graph_error("a target has no kind"))
}

impl UnitGraph {
    /// Reads the graph text. Version 1 only; every unit needs its package, target (kind and entry file),
    /// mode and profile, and every dependency an index inside the graph: anything else is refused, so a
    /// graph that cannot be read to its end never passes the parity check.
    ///
    /// # Errors
    /// The text is not a version 1 unit graph.
    pub fn parse(graph: &str) -> Result<Self, CoverageError> {
        let document: Value =
            serde_json::from_str(graph).map_err(|error| CoverageError::Graph(error.to_string()))?;
        if document.get("version").and_then(Value::as_u64) != Some(1) {
            return Err(graph_error("the graph is not version 1"));
        }
        let raw = document
            .get("units")
            .and_then(Value::as_array)
            .ok_or_else(|| graph_error("missing array `units`"))?;
        let mut units = Vec::with_capacity(raw.len());
        for unit in raw {
            let Value::Object(fields) = unit else {
                return Err(graph_error("a unit is not an object"));
            };
            let dependencies = fields
                .get("dependencies")
                .and_then(Value::as_array)
                .ok_or_else(|| graph_error("a unit has no `dependencies` array"))?
                .iter()
                .map(|entry| dependency(entry, raw.len()))
                .collect::<Result<Vec<_>, _>>()?;
            let target = fields
                .get("target")
                .ok_or_else(|| graph_error("a unit has no target"))?;
            let mut without_dependencies = fields.clone();
            without_dependencies.remove("dependencies");
            if !without_dependencies.contains_key("profile") {
                return Err(graph_error("a unit has no profile"));
            }
            units.push(Unit {
                package_id: text_of(unit, "pkg_id")?.to_owned(),
                key: Value::Object(without_dependencies).to_string(),
                mode: text_of(unit, "mode")?.to_owned(),
                kind: first_kind(target)?.to_owned(),
                source: text_of(target, "src_path")?.to_owned(),
                dependencies,
            });
        }
        if units.is_empty() {
            return Err(graph_error("the graph has no unit"));
        }
        Ok(Self { units })
    }

    /// Every unit with the identity of its dependencies, in unit order: `(unit, [(dependency unit, entry)])`,
    /// so two units of one target that differ only in what they depend on (a library and its `--test`
    /// build) stay apart.
    fn unit_edges(&self) -> Vec<Edge<'_>> {
        self.units
            .iter()
            .map(|unit| {
                let mut dependencies: Vec<(&str, &str)> = unit
                    .dependencies
                    .iter()
                    .map(|(index, entry)| (self.units[*index].key.as_str(), entry.as_str()))
                    .collect();
                dependencies.sort_unstable();
                (unit.key.as_str(), dependencies)
            })
            .collect()
    }

    /// The names of the workspace members (of `metadata`, the output of `cargo metadata --no-deps`) that
    /// have a unit in this graph, sorted: the members a run of this graph must clean first.
    ///
    /// # Errors
    /// The metadata is not the expected shape.
    pub fn member_names(&self, metadata: &str) -> Result<Vec<String>, CoverageError> {
        let members = member_packages(metadata)?;
        let names: BTreeSet<String> = self
            .units
            .iter()
            .filter_map(|unit| members.get(&unit.package_id))
            .map(|member| member.name.clone())
            .collect();
        Ok(names.into_iter().collect())
    }

    /// The units of the workspace members that `cargo check --all-targets` compiles in this graph, in the
    /// shape [`crate::coverage::problems`] compares with the unit reports: every one must report, whether
    /// its package was selected or is only a dependency of a selected one.
    ///
    /// A target of kind `test` or `bench` reports in either mode, a build script in the normal mode. For
    /// any other kind one unit is the normal build and two are the normal build and the `--test` build (a
    /// library and a binary with a harness); any other count, and a mode that cargo does not use to check
    /// (`test`, `doc`), is refused rather than guessed.
    ///
    /// # Errors
    /// The metadata is not the expected shape, or the graph holds a unit that this reading does not know.
    pub fn expected_units(&self, metadata: &str) -> Result<BTreeSet<ExpectedUnit>, CoverageError> {
        let members = member_packages(metadata)?;
        let mut counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();
        for unit in &self.units {
            let Some(member) = members.get(&unit.package_id) else {
                continue;
            };
            match unit.mode.as_str() {
                "check" | "build" => {}
                "run-custom-build" => continue,
                other => {
                    return Err(CoverageError::Graph(format!(
                        "a unit of {} has the mode `{other}`, which a check never builds",
                        member.name
                    )));
                }
            }
            let entry = unit.source.strip_prefix(&member.root).ok_or_else(|| {
                CoverageError::Graph(format!(
                    "target `{}` is outside `{}`",
                    unit.source, member.root
                ))
            })?;
            *counts
                .entry((member.name.clone(), entry.to_owned(), unit.kind.clone()))
                .or_default() += 1;
        }
        let mut expected = BTreeSet::new();
        for ((package, entry, kind), count) in counts {
            let modes = match (kind.as_str(), count) {
                ("test" | "bench", _) => vec![None],
                (_, 1) => vec![Some(false)],
                (other, 2) if other != "custom-build" => vec![Some(false), Some(true)],
                _ => {
                    return Err(CoverageError::Graph(format!(
                        "{package} {entry} ({kind}) has {count} units, a check builds one or two"
                    )));
                }
            };
            for test in modes {
                expected.insert(ExpectedUnit {
                    package: package.clone(),
                    entry: entry.clone(),
                    test,
                    optional: false,
                });
            }
        }
        Ok(expected)
    }
}

/// One entry of a unit's `dependencies`: the index and the rest of the entry as canonical JSON text.
fn dependency(entry: &Value, units: usize) -> Result<(usize, String), CoverageError> {
    let Value::Object(fields) = entry else {
        return Err(graph_error("a dependency is not an object"));
    };
    let index = fields
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|index| usize::try_from(index).ok())
        .filter(|index| *index < units)
        .ok_or_else(|| graph_error("a dependency names no unit of the graph"))?;
    let rest: Map<String, Value> = fields
        .iter()
        .filter(|(name, _)| name.as_str() != "index")
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    Ok((index, Value::Object(rest).to_string()))
}

/// The problems of a subset graph against the whole-workspace graph of the same pass: a unit of the subset
/// that the full graph does not hold (another package, target, profile, platform, mode or feature set) and
/// a unit whose dependencies differ. No problem means that cargo builds every unit of the subset exactly
/// as the whole-workspace run does, so the subset run judges the same code. Each problem is one line; the
/// units are named by package, target and mode, never their whole text.
#[must_use]
pub fn parity_problems(full: &UnitGraph, subset: &UnitGraph) -> Vec<String> {
    let known: BTreeSet<&str> = full.units.iter().map(|unit| unit.key.as_str()).collect();
    let edges: BTreeSet<Edge<'_>> = full.unit_edges().into_iter().collect();
    let mut problems: Vec<String> = subset
        .units
        .iter()
        .filter(|unit| !known.contains(unit.key.as_str()))
        .map(|unit| format!("unit not in the full graph: {}", describe(unit)))
        .collect();
    if problems.is_empty() {
        problems.extend(
            subset
                .units
                .iter()
                .zip(subset.unit_edges())
                .filter(|(_, edge)| !edges.contains(edge))
                .map(|(unit, _)| {
                    format!(
                        "dependencies differ from the full graph: {}",
                        describe(unit)
                    )
                }),
        );
    }
    problems
}

fn describe(unit: &Unit) -> String {
    format!("{} {} {}", unit.package_id, unit.kind, unit.mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    const METADATA: &str = r#"{
      "workspace_members": ["path+file:///w/crates/a#pigeon-a@0.0.0", "path+file:///w/crates/b#pigeon-b@0.0.0"],
      "packages": [
        {"id": "path+file:///w/crates/a#pigeon-a@0.0.0", "name": "pigeon-a", "manifest_path": "/w/crates/a/Cargo.toml"},
        {"id": "path+file:///w/crates/b#pigeon-b@0.0.0", "name": "pigeon-b", "manifest_path": "/w/crates/b/Cargo.toml"},
        {"id": "registry+https://x#serde@1.0.0", "name": "serde", "manifest_path": "/r/serde/Cargo.toml"}
      ]
    }"#;

    const A: &str = "path+file:///w/crates/a#pigeon-a@0.0.0";
    const B: &str = "path+file:///w/crates/b#pigeon-b@0.0.0";
    const SERDE: &str = "registry+https://x#serde@1.0.0";

    /// One unit of a graph text: `(package id, kind, entry, mode, features, dependencies)`.
    type Planted<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a [&'a str],
        &'a [usize],
    );

    fn graph(units: &[Planted<'_>]) -> UnitGraph {
        let units: Vec<String> = units
            .iter()
            .map(|(package, kind, entry, mode, features, dependencies)| {
                let features: Vec<String> = features.iter().map(|f| format!("\"{f}\"")).collect();
                let dependencies: Vec<String> = dependencies
                    .iter()
                    .map(|index| {
                        format!("{{\"index\": {index}, \"extern_crate_name\": \"d{index}\", \"public\": false}}")
                    })
                    .collect();
                format!(
                    "{{\"pkg_id\": \"{package}\", \"target\": {{\"kind\": [\"{kind}\"], \"name\": \"t\", \"src_path\": \"{entry}\"}}, \"profile\": {{\"name\": \"dev\"}}, \"platform\": null, \"mode\": \"{mode}\", \"features\": [{}], \"dependencies\": [{}]}}",
                    features.join(","),
                    dependencies.join(",")
                )
            })
            .collect();
        UnitGraph::parse(&format!(
            "{{\"version\": 1, \"units\": [{}], \"roots\": [0]}}",
            units.join(",")
        ))
        .expect("planted graph")
    }

    fn whole() -> UnitGraph {
        graph(&[
            (SERDE, "lib", "/r/serde/src/lib.rs", "check", &["std"], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[0]),
            (B, "lib", "/w/crates/b/src/lib.rs", "check", &[], &[1]),
        ])
    }

    #[test]
    fn a_subset_whose_units_and_edges_are_in_the_full_graph_has_parity() {
        let subset = graph(&[
            (SERDE, "lib", "/r/serde/src/lib.rs", "check", &["std"], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[0]),
        ]);
        assert_eq!(parity_problems(&whole(), &subset), Vec::<String>::new());
    }

    #[test]
    fn a_feature_that_only_the_subset_lacks_is_no_parity() {
        let subset = graph(&[
            (SERDE, "lib", "/r/serde/src/lib.rs", "check", &[], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[0]),
        ]);
        let problems = parity_problems(&whole(), &subset);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("serde"), "{problems:?}");
    }

    #[test]
    fn a_unit_with_other_dependencies_than_in_the_full_graph_is_no_parity() {
        let subset = graph(&[
            (SERDE, "lib", "/r/serde/src/lib.rs", "check", &["std"], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[]),
        ]);
        let problems = parity_problems(&whole(), &subset);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].starts_with("dependencies differ"),
            "{problems:?}"
        );
    }

    #[test]
    fn a_unit_the_full_graph_lacks_is_no_parity() {
        let subset = graph(&[(A, "lib", "/w/crates/a/src/lib.rs", "build", &[], &[])]);
        assert_eq!(parity_problems(&whole(), &subset).len(), 1);
    }

    #[test]
    fn a_graph_that_cannot_be_read_is_refused() {
        for text in [
            "",
            "{}",
            r#"{"version": 2, "units": []}"#,
            r#"{"version": 1, "units": []}"#,
            r#"{"version": 1, "units": [{"pkg_id": "x"}]}"#,
            r#"{"version": 1, "units": [{"pkg_id": "x", "target": {"kind": ["lib"], "src_path": "/s"}, "profile": {}, "mode": "check", "features": [], "dependencies": [{"index": 5}]}]}"#,
        ] {
            assert!(UnitGraph::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_expected_units_of_a_subset_are_every_member_unit_of_its_graph() {
        let subset = graph(&[
            (SERDE, "lib", "/r/serde/src/lib.rs", "check", &[], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[0]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[0]),
            (A, "test", "/w/crates/a/tests/it.rs", "check", &[], &[0]),
            (B, "lib", "/w/crates/b/src/lib.rs", "check", &[], &[0]),
            (B, "custom-build", "/w/crates/b/build.rs", "build", &[], &[]),
            (
                B,
                "custom-build",
                "/w/crates/b/build.rs",
                "run-custom-build",
                &[],
                &[],
            ),
        ]);
        let expected = subset.expected_units(METADATA).expect("expected");
        let rows: Vec<(String, String, Option<bool>)> = expected
            .into_iter()
            .map(|unit| (unit.package, unit.entry, unit.test))
            .collect();
        let row = |package: &str, entry: &str, test| (package.to_owned(), entry.to_owned(), test);
        assert_eq!(
            rows,
            [
                row("pigeon-a", "src/lib.rs", Some(false)),
                row("pigeon-a", "src/lib.rs", Some(true)),
                row("pigeon-a", "tests/it.rs", None),
                row("pigeon-b", "build.rs", Some(false)),
                row("pigeon-b", "src/lib.rs", Some(false)),
            ]
        );
    }

    #[test]
    fn a_unit_count_or_mode_a_check_never_has_is_refused() {
        let three = graph(&[
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[]),
        ]);
        assert!(three.expected_units(METADATA).is_err());
        let doc = graph(&[(A, "lib", "/w/crates/a/src/lib.rs", "doc", &[], &[])]);
        assert!(doc.expected_units(METADATA).is_err());
        let outside = graph(&[(A, "lib", "/elsewhere/lib.rs", "check", &[], &[])]);
        assert!(outside.expected_units(METADATA).is_err());
    }

    #[test]
    fn the_members_of_a_graph_are_the_workspace_members_that_have_a_unit() {
        let subset = graph(&[
            (SERDE, "lib", "/r/serde/src/lib.rs", "check", &[], &[]),
            (A, "lib", "/w/crates/a/src/lib.rs", "check", &[], &[0]),
        ]);
        assert_eq!(subset.member_names(METADATA).expect("names"), ["pigeon-a"]);
    }

    #[test]
    fn a_scope_judges_the_named_packages_and_no_name_is_the_whole_workspace() {
        let scope = RunScope::of(["pigeon-a".to_owned()]);
        assert!(scope.judges("pigeon-a") && !scope.judges("pigeon-b") && !scope.is_whole());
        let all = RunScope::of(Vec::new());
        assert!(all.judges("pigeon-b") && all.is_whole());
    }
}
