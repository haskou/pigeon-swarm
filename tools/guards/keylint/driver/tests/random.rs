// SPDX-License-Identifier: AGPL-3.0-only
//! The randomness rules against the registry fixture `fixtures/random` (ADR 0013 section 3.8):
//! rule V (a generator value outside the draw functions of `DRAW_SITES`, cases c01 to c13 and E24 to
//! E27) and clause (c) (a generator trait implementation outside `RNG_IMPL_SITES`, cases c1 to c3).
//!
//! The fixture is real `rand`, `rand_core` and `getrandom` at the locked versions, built offline, with
//! no stub. A line that ends with `//~ RAND` must be reported and no other line may be; the lines of
//! the three draw functions that hold a generator and carry no marker are the pass controls (the
//! written type, a closure and `UnwrapErr<OsRng>` inside a draw function, a seeded local generator).

mod common;

use common::{RANDOM_MARKER, Run, Scratch, Setup, cargo_check, marked_lines_with};
use pigeon_keylint_support::random_report::{self, RandomSection};
use std::collections::{BTreeMap, BTreeSet};

const FIXTURE: &str = "random";

fn run_fixture(scratch: &Scratch) -> Run {
    let (reports, target) = (scratch.folder("reports"), scratch.folder("target"));
    cargo_check(&Setup {
        workspace: &scratch.workspace(FIXTURE),
        reports: &reports,
        target: &target,
        all_features: true,
        environment: Vec::new(),
    })
}

#[test]
fn every_marked_line_is_reported_as_a_randomness_error_and_nowhere_else() {
    let scratch = Scratch::new("random-lines");
    let run = run_fixture(&scratch);
    assert!(!run.success, "the rules must fail the build");
    let marked = marked_lines_with(&scratch.workspace(FIXTURE), RANDOM_MARKER, false);
    assert!(
        marked.len() >= 30,
        "the fixture carries its markers: {}",
        marked.len()
    );
    let reported = run.error_lines();
    let missing: Vec<_> = marked.difference(&reported).collect();
    let unexpected: Vec<_> = reported.difference(&marked).collect();
    assert!(
        missing.is_empty() && unexpected.is_empty(),
        "missing {missing:?}, unexpected {unexpected:?}\n{}",
        run.stderr
    );
    let foreign: Vec<&str> = run
        .errors
        .iter()
        .filter(|error| !error.message.starts_with("randomness:"))
        .map(|error| error.message.as_str())
        .collect();
    assert!(
        foreign.is_empty(),
        "only the randomness rules fire here: {foreign:?}"
    );
}

#[test]
fn clause_c_refuses_exactly_the_implementations_outside_the_rows() {
    let scratch = Scratch::new("random-impls");
    let run = run_fixture(&scratch);
    let refused: BTreeSet<(String, usize)> = run
        .errors
        .iter()
        .filter(|error| {
            error
                .message
                .contains("is not an approved generator implementation")
        })
        .filter_map(|error| error.file.clone().map(|file| (file, error.line)))
        .collect();
    let mut per_file: BTreeMap<&str, usize> = BTreeMap::new();
    for (file, _) in &refused {
        *per_file.entry(file.as_str()).or_default() += 1;
    }
    // c1 an unlisted type of each locked `rand_core` that defines traits and one line per spelling of the
    // header (alias, generic self, rooted path, re-export, nested module, function-local, `$tr:path`
    // fragment; the reference self type has its own message); c1 again in a test target, a file that is
    // `#![cfg(test)]` as a whole, an example and a bench; c2 one line per half of the row key: the file
    // (an approved pair in another file), the trait and the self type (in the approved file), the package
    // (the approved pair in another package) and the count (a second approved pair); c3 an
    // implementation made by a macro and one made by `include!`.
    assert_eq!(
        per_file,
        BTreeMap::from([
            ("consumer/benches/throughput.rs", 2),
            ("consumer/examples/demo.rs", 1),
            ("consumer/src/main.rs", 11),
            ("consumer/src/only_tests.rs", 1),
            ("consumer/tests/it.rs", 1),
            ("crypto/src/other.rs", 2),
            ("crypto/src/other/included.rs", 1),
            ("crypto/src/random.rs", 3),
            ("node/src/random.rs", 1),
        ]),
        "{refused:?}"
    );
}

#[test]
fn the_rows_are_seen_by_the_units_and_by_nothing_else() {
    let scratch = Scratch::new("random-rows");
    let run = run_fixture(&scratch);
    let sections: Vec<&RandomSection> = run.reports.iter().map(|report| &report.random).collect();
    assert!(!sections.is_empty(), "every unit files a report");
    let problems = random_report::union_problems(&sections);
    assert!(problems.is_empty(), "{problems:?}");
    let draws: BTreeSet<&str> = sections
        .iter()
        .flat_map(|section| section.draws.iter().map(String::as_str))
        .collect();
    assert_eq!(
        draws,
        BTreeSet::from([
            "pigeon-crypto src/random.rs random::fill",
            "pigeon-crypto src/random.rs random::{impl#0}::try_fill",
        ])
    );
    let implemented: BTreeSet<&str> = sections
        .iter()
        .flat_map(|section| section.impls.iter().map(String::as_str))
        .collect();
    assert_eq!(implemented.len(), 8, "{implemented:?}");
    // The rows are matched by package, file and owner: the second pair of `AbortingRng` is no row.
    assert!(implemented.contains("pigeon-crypto src/random.rs RngCore AbortingRng"));
    assert!(!implemented.contains("pigeon-crypto src/other.rs RngCore AbortingRng"));
    // A unit-test row is seen by the unit of the library tests.
    assert!(implemented.contains("pigeon-crypto src/keys/canary_tests.rs RngCore AcvpRandomness"));
}
