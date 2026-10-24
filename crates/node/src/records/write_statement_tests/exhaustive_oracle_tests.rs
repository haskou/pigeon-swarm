// SPDX-License-Identifier: AGPL-3.0-only
//! The oracle of the row-replacing scan, and what it is known to miss.
//!
//! The oracle reads every run of adjacent literals of a statement, which is
//! cubic and fine for the corpus; the scan must find the same statements in all
//! of it, and in thousands of random statements built from the fragments that
//! make comments, quotes and half words.

use super::planted_tests::{PLANTED_CLEAN, PLANTED_REPLACING};
use super::rust_lexer_tests::lex;
use super::scan_error_tests::ScanError;
use super::statement_scan_tests::{
    add_literal_statements, add_statements, literals_per_statement, replacing_statements,
};
use super::test_support::sorted;

/// Source text the scan is known to miss: each needs a compiler to evaluate.
/// The test below fails when one is found, so a lifted limit is noticed and
/// the module docs are updated (PS-423).
pub(super) const KNOWN_LIMITS: &[&str] = &[
    // Two `const` strings that a function joins: the statement is split over
    // two Rust statements and the join is a `format!` of two names.
    r#"const HEAD: &str = "UPDATE OR "; const TAIL: &str = "REPLACE t SET a = 1"; fn run() { execute(&format!("{HEAD}{TAIL}"), []) }"#,
    // The same with the pair joined by `concat()` over the two names.
    r#"const HEAD: &str = "UPDATE OR "; const TAIL: &str = "REPLACE t SET a = 1"; fn run() { execute(&[HEAD, TAIL].concat(), []) }"#,
    // A macro under another name: `inc!` is `include_str!`, and nothing here
    // evaluates a `use ... as`.
    r#"use std::include_str as inc; fn run() { batch(inc!("store.sql")); }"#,
    // Bare tokens that a macro of the crate turns into a string.
    r"execute(sql!(INSERT OR REPLACE INTO t VALUES (1)), [])",
];

#[test]
fn the_limits_of_the_scan_are_documented_by_a_fixture_each() {
    for &source in KNOWN_LIMITS {
        assert_eq!(
            replacing_statements(source),
            Ok(Vec::new()),
            "the scan now finds this: move it to PLANTED_REPLACING and update the docs: {source}"
        );
    }
}

/// `execute(concat!(...))` over `pieces`, each a string literal.
fn call_with_literals(pieces: &[&str]) -> String {
    let literals: Vec<String> = pieces.iter().map(|piece| format!("{piece:?}")).collect();
    format!("execute(concat!({}), [])", literals.join(", "))
}

/// The old scan: every run of adjacent literals, joined with nothing and with a
/// space. Cubic; kept here as the oracle for the real one.
fn exhaustive_over_literals(literals: &[&str]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for start in 0..literals.len() {
        for end in start + 1..=literals.len() {
            for separator in ["", " "] {
                add_statements(&literals[start..end].join(separator), true, &mut found);
            }
        }
    }
    found
}

/// [`exhaustive_over_literals`] for every Rust statement of `source`.
fn exhaustive_replacing_statements(source: &str) -> Result<Vec<&'static str>, ScanError> {
    let tokens = lex(source)?;
    let mut found = Vec::new();
    for literals in literals_per_statement(&tokens) {
        found.extend(exhaustive_over_literals(&literals));
    }
    Ok(found)
}

/// How many adjacent literals one run of the scan joined before PS-428 (PS-423
/// capped it); the tests step over that old edge.
const OLD_WINDOW: usize = 16;

/// Pieces of a statement that the old window was too short to see behind an
/// opener: `opener`, `INSERT O`, `gap` empty literals, `R REPLACE`, `closer`.
fn statement_behind(opener: &str, gap: usize, closer: &str) -> String {
    let mut pieces = vec![opener, "INSERT O"];
    pieces.extend(std::iter::repeat_n("", gap));
    pieces.extend(["R REPLACE", closer]);
    call_with_literals(&pieces)
}

#[test]
fn the_linear_scan_finds_what_the_exhaustive_scan_finds() {
    let long = call_with_literals(
        &["INSERT ", "O"]
            .into_iter()
            .chain(std::iter::repeat_n("", 2 * OLD_WINDOW))
            .chain(["R REPLACE INTO t"])
            .collect::<Vec<_>>(),
    );
    let corpus = PLANTED_REPLACING
        .iter()
        .map(|&(source, _)| source)
        .chain(PLANTED_CLEAN.iter().copied())
        .chain(KNOWN_LIMITS.iter().copied())
        .chain([long.as_str()]);
    for source in corpus {
        assert_eq!(
            sorted(replacing_statements(source)),
            sorted(exhaustive_replacing_statements(source)),
            "{source}"
        );
    }
}

/// The fragments of the random statements: openers and closers of every comment
/// and quote, words of the statements and parts of them, and the characters
/// that join or split words.
const FRAGMENTS: &[&str] = &[
    "/*",
    "*/",
    "'",
    "\"",
    "`",
    "[",
    "]",
    "--",
    "\n",
    "{",
    "}",
    "x",
    " ",
    "",
    "OR",
    "REPLACE",
    "INTO",
    "INSERT",
    "ON",
    "CONFLICT",
    "O",
    "R",
    "REPL",
    "ACE",
    "or replace",
];

/// A fixed pseudo-random sequence (xorshift64): the test is the same every run.
struct Sequence(u64);

impl Sequence {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(bound).unwrap()).unwrap()
    }
}

#[test]
fn the_scan_finds_what_the_exhaustive_scan_finds_on_random_statements() {
    let mut sequence = Sequence(0x9E37_79B9_7F4A_7C15);
    for _ in 0..30_000 {
        let count = 1 + sequence.below(8);
        let literals: Vec<&str> = (0..count)
            .map(|_| FRAGMENTS[sequence.below(FRAGMENTS.len())])
            .collect();
        let mut found = Vec::new();
        add_literal_statements(&literals, &mut found);
        found.sort_unstable();
        let mut expected = exhaustive_over_literals(&literals);
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(found, expected, "{literals:?}");
    }
}

#[test]
fn a_statement_of_many_literals_is_read_joined_whole() {
    let pieces: Vec<&str> = ["INSERT ", "O"]
        .into_iter()
        .chain(std::iter::repeat_n("", 2 * OLD_WINDOW))
        .chain(["R REPLACE INTO t"])
        .collect();
    assert_eq!(
        sorted(replacing_statements(&call_with_literals(&pieces))),
        Ok(vec!["or replace", "replace into"])
    );
}

#[test]
fn a_statement_behind_an_opener_is_seen_however_many_literals_are_between() {
    // PS-423 saw it up to the edge of its window of 16 literals and missed it
    // one literal later; the exhaustive scan sees both.
    for opener_and_closer in [
        ("/*", "*/"),
        ("'", "'"),
        ("\"", "\""),
        ("`", "`"),
        ("[", "]"),
    ] {
        let (opener, closer) = opener_and_closer;
        for gap in [
            0,
            OLD_WINDOW - 2,
            OLD_WINDOW - 1,
            OLD_WINDOW,
            3 * OLD_WINDOW,
        ] {
            let source = statement_behind(opener, gap, closer);
            assert_eq!(
                replacing_statements(&source),
                Ok(vec!["or replace"]),
                "{opener} {gap} {closer}"
            );
            assert_eq!(
                exhaustive_replacing_statements(&source),
                Ok(vec!["or replace"]),
                "{opener} {gap} {closer}"
            );
        }
    }
}

#[test]
fn a_statement_behind_an_opener_in_the_same_literal_is_seen_beyond_the_old_window() {
    // The opener and the first words share a literal, so the run that must start
    // there is not at the start of a later literal.
    let mut pieces = vec!["/* INSERT O"];
    pieces.extend(std::iter::repeat_n("", 3 * OLD_WINDOW));
    pieces.extend(["R REPLACE", "*/"]);
    assert_eq!(
        replacing_statements(&call_with_literals(&pieces)),
        Ok(vec!["or replace"])
    );
}

/// How long the scan of `source` takes.
fn time_of(source: &str) -> (Result<Vec<&'static str>, ScanError>, std::time::Duration) {
    let started = std::time::Instant::now();
    let found = replacing_statements(source);
    (found, started.elapsed())
}

#[test]
fn a_statement_of_600_literals_is_scanned_in_under_a_second() {
    // The old scan took 134 s on 600 literals (PS-398 review).
    let limit = std::time::Duration::from_secs(1);
    let plain: Vec<&str> = std::iter::repeat_n("SELECT 1 ", 598)
        .chain(["INSERT OR", "REPLACE INTO t"])
        .collect();
    let hiding: Vec<&str> = std::iter::repeat_n("/* ' [ -- ", 600).collect();
    let words: Vec<&str> = std::iter::repeat_n("OR ", 600).collect();
    let behind: Vec<&str> = ["/*", "INSERT O"]
        .into_iter()
        .chain(std::iter::repeat_n("", 596))
        .chain(["R REPLACE", "*/"])
        .collect();
    for (name, pieces, expected) in [
        ("plain", plain, vec!["or replace", "replace into"]),
        ("openers", hiding, Vec::new()),
        ("words", words, Vec::new()),
        ("behind an opener", behind, vec!["or replace"]),
    ] {
        let (found, elapsed) = time_of(&call_with_literals(&pieces));
        assert_eq!(sorted(found), Ok(expected), "{name}");
        assert!(elapsed < limit, "{name}: {elapsed:?}");
    }
}

#[test]
fn the_time_of_the_scan_grows_with_the_literals_and_not_with_their_square() {
    // 2400 literals is four times 600: a linear scan takes about four times as
    // long, a quadratic one sixteen, a cubic one sixty-four. The factor leaves
    // room for a busy machine. Text full of openers that never close is not in
    // this test: each of them scans to the end of the text (the 600-literal test
    // above bounds that case).
    let pieces = |count: usize| call_with_literals(&vec!["SELECT 1 "; count]);
    let quoted = |count: usize| call_with_literals(&vec!["SELECT ' a "; count]);
    for build in [&pieces as &dyn Fn(usize) -> String, &quoted] {
        let (small, large) = (build(600), build(2400));
        let best_of = |source: &str| (0..3).map(|_| time_of(source).1).min().unwrap();
        let (small_time, large_time) = (best_of(&small), best_of(&large));
        assert!(
            large_time < small_time * 10,
            "600 literals: {small_time:?}, 2400: {large_time:?}"
        );
    }
}
