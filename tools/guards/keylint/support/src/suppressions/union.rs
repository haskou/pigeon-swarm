// SPDX-License-Identifier: AGPL-3.0-only
//! The judgement over the unit reports of every run together (PS-833 R2, R6, R7 and the gated pair):
//! the part of the suppression-site rule that one compiled unit cannot decide, because it needs the
//! union of what every unit and every run saw.

use super::{
    Entry, LintClass, ParsedFile, REQUIRED_PLAIN_RUNS, REQUIRED_WASM_RUNS, SCHEMA, WASM_PACKAGE,
    classify_lint_path, describe, entry_problems, matches_gated, text_digest,
};
use crate::pinned_sites::{GuardedLint, NodeKind, Site, Table};
use crate::report::UnitReport;
use crate::unit_graph::RunScope;
use std::collections::{BTreeMap, BTreeSet};

/// R7: the `workspace` stage files exactly [`REQUIRED_PLAIN_RUNS`] folders under `--reports` (all
/// features and default features, each in the dev and the release profile) and [`REQUIRED_WASM_RUNS`]
/// under `--wasm-reports` (the wasm32 run of `pigeon-platform`). The shape is checked, not only the
/// total: five `--reports` and no `--wasm-reports` is a stage that ran something else.
#[must_use]
pub fn run_count_problems(plain_runs: usize, wasm_runs: usize) -> Vec<String> {
    run_count_problems_for(plain_runs, wasm_runs, &RunScope::Whole)
}

/// [`run_count_problems`] for the part of the workspace a run judges: the wasm32 run belongs to
/// `pigeon-platform`, so a run that selected other packages files none and expects none.
#[must_use]
pub fn run_count_problems_for(
    plain_runs: usize,
    wasm_runs: usize,
    scope: &RunScope,
) -> Vec<String> {
    let wasm_required = if scope.judges(WASM_PACKAGE) {
        REQUIRED_WASM_RUNS
    } else {
        0
    };
    if plain_runs == REQUIRED_PLAIN_RUNS && wasm_runs == wasm_required {
        return Vec::new();
    }
    vec![format!(
        "R7: {plain_runs} --reports and {wasm_runs} --wasm-reports folder(s) given, the workspace stage files {REQUIRED_PLAIN_RUNS} and {wasm_required}: a partial run cannot judge the suppression sites"
    )]
}

/// The problems of a set of unit reports against the table (R2, R6, R7 and the gated pair), judged over
/// the reports of every run together.
///
/// `pin` is the rustc commit the driver must have been built with; `rows_text` is the table text the
/// reports must have been judged against.
#[must_use]
pub fn union_problems(
    table: &Table,
    rows_text: &str,
    pin: &str,
    reports: &[UnitReport],
) -> Vec<String> {
    union_problems_for(table, rows_text, pin, reports, &RunScope::Whole)
}

/// [`union_problems`] for the part of the workspace a run judges (SL-HOLD-SPEED2 item 5). Every site in
/// every report is judged whatever its package: a site without a row, or with another digest, is red. What
/// only the selected packages can make red is judged for them alone: a pinned site that no report shows (a
/// stale row), the parser counts of a row file (R6) and the gated pair of the key adapter. The rows of the
/// other packages are named by [`deferred_packages`] and judged by the gate.
#[must_use]
pub fn union_problems_for(
    table: &Table,
    rows_text: &str,
    pin: &str,
    reports: &[UnitReport],
    scope: &RunScope,
) -> Vec<String> {
    let mut problems = Vec::new();
    if reports.is_empty() {
        return vec!["no unit report: the suppression sites cannot be judged".to_owned()];
    }
    problems.extend(section_problems(rows_text, pin, reports));
    let observed = collect(reports, &mut problems);
    for (package, entry) in observed.values() {
        problems.extend(entry_problems(table, package, entry));
    }
    problems.extend(site_set_problems(table, &observed, scope));
    problems.extend(gated_problems(table, &observed, scope));
    problems.extend(parser_problems(table, reports, scope));
    problems
}

/// The packages that have a row or a gated entry in `table` and are outside `scope`, sorted: what a
/// run of that scope leaves to the gate.
#[must_use]
pub fn deferred_packages(table: &Table, scope: &RunScope) -> Vec<String> {
    let rows = table.rows.iter().map(|row| row.package.as_str());
    let gated = table.gated.iter().map(|gated| gated.package.as_str());
    rows.chain(gated)
        .filter(|package| !scope.judges(package))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn section_problems(rows_text: &str, pin: &str, reports: &[UnitReport]) -> Vec<String> {
    let rows_digest = text_digest(rows_text);
    let mut problems = BTreeSet::new();
    for report in reports {
        let section = &report.suppressions;
        if section.schema != SCHEMA {
            problems.insert(format!(
                "R7: a unit report of {} {} has schema {}, this helper reads {SCHEMA}",
                report.package, report.entry, section.schema
            ));
        }
        if section.driver != pin {
            problems.insert(format!(
                "R7: a unit report of {} {} was filed by a driver built with rustc {}, the pin is {pin}",
                report.package, report.entry, section.driver
            ));
        }
        if section.rows_digest != rows_digest {
            problems.insert(format!(
                "R7: a unit report of {} {} was judged against another table than the one checked in (digest {}, expected {rows_digest})",
                report.package, report.entry, section.rows_digest
            ));
        }
    }
    problems.into_iter().collect()
}

/// The deduplicated entries: one per attribute span, whatever number of units compile its file (E15).
/// Two units that disagree about the same attribute are a problem of their own.
fn collect(
    reports: &[UnitReport],
    problems: &mut Vec<String>,
) -> BTreeMap<(String, String, u32, String), (String, Entry)> {
    let mut observed: BTreeMap<(String, String, u32, String), (String, Entry)> = BTreeMap::new();
    for report in reports {
        for entry in &report.suppressions.entries {
            let key = (
                report.package.clone(),
                entry.file.clone(),
                entry.start,
                entry.lint.clone(),
            );
            match observed.get(&key) {
                None => {
                    observed.insert(key, (report.package.clone(), entry.clone()));
                }
                Some((_, known)) if known == entry => {}
                Some((_, known)) => problems.push(format!(
                    "R7: units disagree about {}: owner `{}` digest {} against owner `{}` digest {}",
                    describe(&report.package, entry),
                    known.owner,
                    known.digest,
                    entry.owner,
                    entry.digest
                )),
            }
        }
    }
    observed
}

type Observed = BTreeMap<(String, String, u32, String), (String, Entry)>;

/// R1/R2: for every guarded lint of every file, the sites the units compile are exactly the pinned
/// ones. A pinned site no unit compiled is a stale row (or code behind a `cfg` no run enables), judged for
/// the packages of `scope` only; an observed site that is not pinned has no review, in any package.
fn site_set_problems(table: &Table, observed: &Observed, scope: &RunScope) -> Vec<String> {
    let mut problems = Vec::new();
    let mut by_row: BTreeMap<(String, String, GuardedLint), Vec<Site>> = BTreeMap::new();
    for (package, entry) in observed.values() {
        let LintClass::Guarded(lint) = classify_lint_path(&entry.lint) else {
            continue;
        };
        if matches_gated(table, package, entry) {
            continue;
        }
        let site = Site {
            owner: entry.owner.clone(),
            kind: NodeKind::parse(&entry.kind).unwrap_or(NodeKind::OtherNode),
            digest: entry.digest.clone(),
        };
        by_row
            .entry((package.clone(), entry.file.clone(), lint))
            .or_default()
            .push(site);
    }
    for row in &table.rows {
        let seen = by_row
            .remove(&(row.package.clone(), row.file.clone(), row.lint))
            .unwrap_or_default();
        for pinned in &row.sites {
            if scope.judges(&row.package) && !seen.contains(pinned) {
                problems.push(format!(
                    "R2: row `{}` pins `{}` ({}, digest {}), which no analysed unit compiled: a stale row, a renamed file or code behind a cfg",
                    row.key_text(),
                    pinned.owner,
                    pinned.kind.name(),
                    pinned.digest
                ));
            }
        }
        let mut counted: BTreeSet<&Site> = BTreeSet::new();
        for site in &seen {
            if !row.sites.contains(site) || !counted.insert(site) {
                problems.push(format!(
                    "R2: row `{}` meets a site it does not pin: `{}` ({}, digest {})",
                    row.key_text(),
                    site.owner,
                    site.kind.name(),
                    site.digest
                ));
            }
        }
    }
    for ((package, file, lint), sites) in by_row {
        problems.push(format!(
            "R1: {} suppression site(s) of `{}` in {package} {file} have no row",
            sites.len(),
            lint.name()
        ));
    }
    problems
}

/// The gated pair: the module `keys` carries each gated entry exactly once, nothing else gated.
fn gated_problems(table: &Table, observed: &Observed, scope: &RunScope) -> Vec<String> {
    let mut problems = Vec::new();
    for gated in table
        .gated
        .iter()
        .filter(|gated| scope.judges(&gated.package))
    {
        let count = observed
            .values()
            .filter(|(package, entry)| {
                *package == gated.package
                    && matches_gated(table, package, entry)
                    && classify_lint_path(&entry.lint) == LintClass::Guarded(gated.lint)
                    && entry.file == gated.file
            })
            .count();
        if count != 1 {
            problems.push(format!(
                "R7: the gated entry `{} {} {}` was seen {count} times (once expected): the key adapter's audit gate changed",
                gated.package,
                gated.file,
                gated.lint.name()
            ));
        }
    }
    problems
}

/// R6: for every file with a row, the parser pass count of each guarded lint equals the pinned count
/// (zero when the file has no row for that lint), across every `cfg` branch. Judged for the files of the
/// packages of `scope`: a package outside it may have filed no report in a subset run.
fn parser_problems(table: &Table, reports: &[UnitReport], scope: &RunScope) -> Vec<String> {
    let mut problems = BTreeSet::new();
    let files: BTreeSet<(&str, &str)> = table
        .rows
        .iter()
        .filter(|row| scope.judges(&row.package))
        .map(|row| (row.package.as_str(), row.file.as_str()))
        .collect();
    for (package, file) in files {
        let package_reports: Vec<&UnitReport> = reports
            .iter()
            .filter(|report| report.package == package)
            .collect();
        if package_reports.is_empty() {
            problems.insert(format!(
                "R6: no unit of {package} filed a report, so the parser pass over {file} never ran"
            ));
            continue;
        }
        let counts: BTreeSet<&ParsedFile> = package_reports
            .iter()
            .flat_map(|report| report.suppressions.parsed.iter())
            .filter(|parsed| parsed.file == file)
            .collect();
        let Some(parsed) = counts.iter().next() else {
            problems.insert(format!(
                "R6: the parser pass did not read {file} of {package}"
            ));
            continue;
        };
        if counts.len() > 1 {
            problems.insert(format!(
                "R6: units of {package} disagree on what the parser found in {file}"
            ));
        }
        for lint in GuardedLint::ALL {
            let pinned = table
                .row(package, file, lint)
                .map_or(0, |row| u32::try_from(row.sites.len()).unwrap_or(u32::MAX));
            if parsed.count(lint) != pinned {
                problems.insert(format!(
                    "R6: the parser found {} `{}` suppression(s) in {file} of {package} across every cfg branch, the table pins {pinned}",
                    parsed.count(lint),
                    lint.name()
                ));
            }
        }
        if parsed.refused + parsed.in_macro + parsed.mentions > 0 {
            problems.insert(format!(
                "R6: {file} of {package} holds {} refused name(s), {} suppression(s) inside a macro and {} mention(s) of a guarded lint outside an attribute",
                parsed.refused, parsed.in_macro, parsed.mentions
            ));
        }
    }
    problems.into_iter().collect()
}
