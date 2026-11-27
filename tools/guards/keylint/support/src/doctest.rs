// SPDX-License-Identifier: AGPL-3.0-only
//! Doctests (SL-PS799 holder, doctests): `cargo test --doc` hands every doctest to the driver through
//! rustdoc's `--test-builder`. The check reads the cargo log: each library with a doctest that ran must
//! have filed a doctest report, or the driver was never started for it.

use crate::report::UnitReport;
use std::collections::BTreeMap;

/// The `entry` the driver records for a unit compiled from standard input (a doctest).
pub const DOCTEST_ENTRY: &str = "<doctest>";

/// How many doctests ran per library, read from the `Doc-tests <library>` and `running N test(s)` lines
/// of a `cargo test --doc` log.
#[must_use]
pub fn doctests_run(log: &str) -> BTreeMap<String, u32> {
    let mut counts = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in log.lines() {
        let line = line.trim();
        if let Some(library) = line.strip_prefix("Doc-tests ") {
            current = Some(library.trim().to_owned());
        } else if let (Some(library), Some(rest)) = (&current, line.strip_prefix("running ")) {
            let number = rest
                .split_whitespace()
                .next()
                .and_then(|word| word.parse::<u32>().ok());
            if let Some(number) = number {
                *counts.entry(library.clone()).or_insert(0) += number;
            }
        }
    }
    counts
}

/// One line per problem: a library whose doctests ran without a report, a report that is not a doctest
/// report, and a report that holds violations.
#[must_use]
pub fn problems(log: &str, reports: &[UnitReport]) -> Vec<String> {
    let mut lines = Vec::new();
    for (library, count) in doctests_run(log).iter().filter(|(_, count)| **count > 0) {
        let reported = reports.iter().any(|report| {
            report.entry == DOCTEST_ENTRY && report.package.replace('-', "_") == *library
        });
        if !reported {
            lines.push(format!(
                "{count} doctests of {library} ran but the driver filed no report for them"
            ));
        }
    }
    for report in reports {
        if report.entry != DOCTEST_ENTRY {
            lines.push(format!(
                "report {} {} is not a doctest report",
                report.package, report.entry
            ));
        }
        if report.violations > 0 {
            lines.push(format!(
                "{} violations in a doctest of {}",
                report.violations, report.package
            ));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "   Doc-tests pigeon_crypto\n\nrunning 2 tests\ntest a ... ok\n\n   Doc-tests pigeon_sdk\n\nrunning 0 tests\n";

    fn report(package: &str, entry: &str, violations: u32) -> UnitReport {
        UnitReport {
            package: package.to_owned(),
            entry: entry.to_owned(),
            test: false,
            crate_name: "rust_out".to_owned(),
            features: Vec::new(),
            violations,
            adapter: None,
            suppressions: crate::suppressions::SuppressionSection::empty("", ""),
            macros: crate::macro_origin::MacroSection::empty(""),
            random: crate::random_report::RandomSection::default(),
        }
    }

    #[test]
    fn the_doctest_counts_are_read_per_library() {
        let counts = doctests_run(LOG);
        assert_eq!(counts.get("pigeon_crypto"), Some(&2));
        assert_eq!(counts.get("pigeon_sdk"), Some(&0));
    }

    #[test]
    fn a_library_whose_doctests_ran_needs_a_report() {
        assert_eq!(problems(LOG, &[]).len(), 1);
        assert_eq!(
            problems(LOG, &[report("pigeon-crypto", DOCTEST_ENTRY, 0)]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_library_with_zero_doctests_needs_none() {
        let log = "   Doc-tests pigeon_sdk\n\nrunning 0 tests\n";
        assert_eq!(problems(log, &[]), Vec::<String>::new());
    }

    #[test]
    fn a_report_that_is_not_a_doctest_or_holds_violations_is_a_problem() {
        let lines = problems(
            "",
            &[
                report("pigeon-crypto", "src/lib.rs", 0),
                report("pigeon-crypto", DOCTEST_ENTRY, 1),
            ],
        );
        assert_eq!(lines.len(), 2);
    }
}
