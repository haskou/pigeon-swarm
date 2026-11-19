// SPDX-License-Identifier: AGPL-3.0-only
//! Controls of the macro-origin judgement (PS-855): each form the holder refuses has a planted case.

use super::judge::{
    Expanded, MacroSection, SCHEMA, digest, judge, union_problems, union_problems_for,
};
use super::lock::Lock;
use super::origin::{Origin, resolve};
use super::rows::{Class, Rows, RowsError};
use crate::unit_graph::RunScope;
use std::fmt::Write as _;
use std::path::Path;

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const SPARSE: &str = "sparse+https://index.crates.io/";
const HOME: &str = "/usr/local/cargo";
const SUM_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SUM_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SUM_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn row(package: &str, version: &str, checksum: &str, class: &str) -> String {
    format!(
        "[[crate]]\npackage = \"{package}\"\nversion = \"{version}\"\nsource = \"{REGISTRY}\"\nchecksum = \"{checksum}\"\nclass = \"{class}\"\nreason = \"r\"\nevidence = \"e\"\n"
    )
}

fn rows(text: &str) -> Rows {
    Rows::parse(text).expect("rows")
}

fn lock_entry(name: &str, version: &str, checksum: Option<&str>, dependencies: &[&str]) -> String {
    let mut text = format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n");
    if let Some(checksum) = checksum {
        let _ = write!(text, "source = \"{REGISTRY}\"\nchecksum = \"{checksum}\"\n");
    }
    if !dependencies.is_empty() {
        let list: Vec<String> = dependencies.iter().map(|d| format!("\"{d}\"")).collect();
        let _ = writeln!(text, "dependencies = [{}]", list.join(", "));
    }
    text + "\n"
}

fn lock(entries: &[String]) -> Lock {
    Lock::parse(&entries.concat()).expect("lock")
}

fn expanded(package: &str, version: &str, checksum: &str, proc_macro: bool) -> Expanded {
    Expanded {
        package: package.to_owned(),
        version: version.to_owned(),
        source: REGISTRY.to_owned(),
        checksum: checksum.to_owned(),
        proc_macro,
    }
}

fn section(rows_text: &str, found: Vec<Expanded>) -> MacroSection {
    MacroSection {
        schema: SCHEMA,
        rows_digest: digest(rows_text),
        judged: true,
        local_expansions: 3,
        expanded: found,
    }
}

fn contains(problems: &[String], text: &str) -> bool {
    problems.iter().any(|problem| problem.contains(text))
}

// ---- rows

#[test]
fn well_formed_rows_parse() {
    let parsed = rows(
        &(row("derive-x", "1.0.0", SUM_A, "proc-macro")
            + &row("decl", "2.0.0", SUM_B, "declarative")),
    );
    assert_eq!(parsed.0.len(), 2);
    assert_eq!(parsed.0[0].class, Class::ProcMacro);
}

#[test]
fn malformed_rows_are_refused_one_form_at_a_time() {
    let good = row("a", "1.0.0", SUM_A, "proc-macro");
    let bad: Vec<(&str, String)> = vec![
        ("empty file", String::new()),
        ("unknown key", good.replace("evidence", "evidens")),
        ("extra key", format!("{good}extra = 1\n")),
        ("unknown class", good.replace("proc-macro", "derive")),
        ("short checksum", good.replace(SUM_A, &SUM_A[..63])),
        (
            "uppercase checksum",
            good.replace(SUM_A, &SUM_A.to_uppercase()),
        ),
        ("non-hex checksum", good.replace(SUM_A, &"g".repeat(64))),
        (
            "empty reason",
            good.replace("reason = \"r\"", "reason = \"  \""),
        ),
        (
            "empty evidence",
            good.replace("evidence = \"e\"", "evidence = \"\""),
        ),
        ("path source", good.replace(REGISTRY, "path+file:///x")),
        (
            "git source",
            good.replace(REGISTRY, "git+https://example.org/x#abc"),
        ),
        ("duplicate", format!("{good}{good}")),
        ("empty version", good.replace("1.0.0", "")),
        ("not toml", "[[crate".to_owned()),
    ];
    for (name, text) in bad {
        assert!(Rows::parse(&text).is_err(), "{name} must be refused");
    }
}

#[test]
fn joiners_and_the_discriminator_never_get_a_row() {
    for package in ["paste", "pastey", "rustversion"] {
        let error = Rows::parse(&row(package, "1.0.0", SUM_A, "proc-macro")).unwrap_err();
        assert!(matches!(error, RowsError::Row { .. }), "{package}: {error}");
    }
}

#[test]
fn two_versions_of_one_package_are_two_rows() {
    let parsed = rows(
        &(row("thiserror-impl", "1.0.69", SUM_A, "proc-macro")
            + &row("thiserror-impl", "2.0.21", SUM_B, "proc-macro")),
    );
    assert_eq!(parsed.0.len(), 2);
}

#[test]
fn the_shipped_rows_are_well_formed() {
    Rows::shipped().expect("expanded-macro-crates.toml");
}

// ---- origin

fn registry_lock() -> Lock {
    lock(&[
        lock_entry("derive-x", "1.0.0", Some(SUM_A), &[]),
        lock_entry("local-thing", "0.1.0", None, &[]),
    ])
}

fn resolve_path(path: &str) -> Result<Origin, String> {
    resolve(Path::new(path), Path::new(HOME), &registry_lock())
}

const INDEX: &str = "github.com-1ecc6299db9ec823";

#[test]
fn a_locked_registry_release_resolves_with_its_source_and_checksum() {
    let origin = resolve_path(&format!(
        "{HOME}/registry/src/{INDEX}/derive-x-1.0.0/src/lib.rs"
    ))
    .expect("origin");
    assert_eq!(origin.name, "derive-x");
    assert_eq!(origin.checksum, SUM_A);
    assert_eq!(origin.source, REGISTRY);
}

#[test]
fn cratesio_under_its_git_index_spelling_may_sit_in_a_sparse_index_folder() {
    let origin = resolve_path(&format!(
        "{HOME}/registry/src/index.crates.io-1949cf8c6b5b557f/derive-x-1.0.0/src/lib.rs"
    ));
    assert!(origin.is_ok(), "{origin:?}");
}

#[test]
fn a_sparse_index_folder_belongs_to_a_sparse_source() {
    let lock = Lock::parse(&format!(
        "[[package]]\nname = \"derive-x\"\nversion = \"1.0.0\"\nsource = \"{SPARSE}\"\nchecksum = \"{SUM_A}\"\n"
    ))
    .expect("lock");
    let good = resolve(
        Path::new(&format!(
            "{HOME}/registry/src/index.crates.io-1949cf8c6b5b557f/derive-x-1.0.0/src/lib.rs"
        )),
        Path::new(HOME),
        &lock,
    );
    assert!(good.is_ok(), "{good:?}");
    let wrong = resolve(
        Path::new(&format!(
            "{HOME}/registry/src/{INDEX}/derive-x-1.0.0/src/lib.rs"
        )),
        Path::new(HOME),
        &lock,
    );
    assert!(
        wrong.is_err(),
        "an index folder of another registry host is refused"
    );
}

#[test]
fn every_origin_that_is_not_a_locked_registry_release_is_refused() {
    let cases = [
        (
            "a path package of the repository",
            "crates/derive-x/src/lib.rs".to_owned(),
        ),
        (
            "a copy outside the registry",
            "/work/derive-x-1.0.0/src/lib.rs".to_owned(),
        ),
        (
            "a git checkout",
            format!("{HOME}/git/checkouts/derive-x-1.0.0/src/lib.rs"),
        ),
        (
            "a vendor folder",
            "/work/vendor/derive-x-1.0.0/src/lib.rs".to_owned(),
        ),
        (
            "a generated file",
            "/target/debug/build/derive-x-1.0.0/out/gen.rs".to_owned(),
        ),
        (
            "another release than the locked one",
            format!("{HOME}/registry/src/{INDEX}/derive-x-9.9.9/src/lib.rs"),
        ),
        (
            "a path package of the lock",
            format!("{HOME}/registry/src/{INDEX}/local-thing-0.1.0/src/lib.rs"),
        ),
        (
            "a package the lock does not have",
            format!("{HOME}/registry/src/{INDEX}/ghost-1.0.0/src/lib.rs"),
        ),
        (
            "the release folder itself",
            format!("{HOME}/registry/src/{INDEX}/derive-x-1.0.0"),
        ),
        (
            "a climb out of the release",
            format!("{HOME}/registry/src/{INDEX}/derive-x-1.0.0/../../../../evil.rs"),
        ),
        (
            "another index host",
            format!("{HOME}/registry/src/evil.example-1234/derive-x-1.0.0/src/lib.rs"),
        ),
    ];
    for (name, path) in cases {
        assert!(resolve_path(&path).is_err(), "{name}: {path}");
    }
}

#[test]
fn a_registry_entry_without_a_checksum_is_refused() {
    let lock = Lock::parse(&format!(
        "[[package]]\nname = \"derive-x\"\nversion = \"1.0.0\"\nsource = \"{REGISTRY}\"\n"
    ))
    .expect("lock");
    let outcome = resolve(
        Path::new(&format!(
            "{HOME}/registry/src/{INDEX}/derive-x-1.0.0/src/lib.rs"
        )),
        Path::new(HOME),
        &lock,
    );
    assert!(outcome.is_err());
}

#[test]
fn a_folder_that_two_lock_entries_claim_is_refused() {
    let lock = Lock::parse(&format!(
        "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{REGISTRY}\"\nchecksum = \"{SUM_A}\"\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"git+https://example.org/a#abc\"\n"
    ))
    .expect("lock");
    let outcome = resolve(
        Path::new(&format!("{HOME}/registry/src/{INDEX}/a-1.0.0/src/lib.rs")),
        Path::new(HOME),
        &lock,
    );
    assert!(outcome.is_err());
}

// ---- one record

#[test]
fn a_reviewed_crate_passes() {
    let rows = rows(&row("derive-x", "1.0.0", SUM_A, "proc-macro"));
    assert_eq!(
        judge(&rows, &expanded("derive-x", "1.0.0", SUM_A, true)),
        Vec::<String>::new()
    );
}

#[test]
fn an_unlisted_crate_is_refused() {
    let rows = rows(&row("derive-x", "1.0.0", SUM_A, "proc-macro"));
    let problems = judge(&rows, &expanded("other", "1.0.0", SUM_A, true));
    assert!(contains(&problems, "unlisted"), "{problems:?}");
}

#[test]
fn another_version_of_a_listed_crate_is_a_changed_row_naming_both() {
    let rows = rows(&row("derive-x", "1.0.0", SUM_A, "proc-macro"));
    let problems = judge(&rows, &expanded("derive-x", "1.0.1", SUM_A, true));
    assert!(contains(&problems, "changed row"), "{problems:?}");
    assert!(contains(&problems, "derive-x 1.0.1") && contains(&problems, "derive-x 1.0.0"));
}

#[test]
fn another_checksum_or_source_of_a_listed_release_is_a_changed_row_naming_both() {
    let rows = rows(&row("derive-x", "1.0.0", SUM_A, "proc-macro"));
    let problems = judge(&rows, &expanded("derive-x", "1.0.0", SUM_B, true));
    assert!(
        contains(&problems, "changed row")
            && contains(&problems, SUM_A)
            && contains(&problems, SUM_B),
        "{problems:?}"
    );
    let mut other_source = expanded("derive-x", "1.0.0", SUM_A, true);
    other_source.source = SPARSE.to_owned();
    assert!(contains(&judge(&rows, &other_source), "changed row"));
}

#[test]
fn a_row_class_that_differs_from_what_the_compiler_loaded_is_refused() {
    let rows = rows(&row("derive-x", "1.0.0", SUM_A, "declarative"));
    assert!(contains(
        &judge(&rows, &expanded("derive-x", "1.0.0", SUM_A, true)),
        "class"
    ));
    let closure_row = self::rows(&row("derive-x", "1.0.0", SUM_A, "expansion-closure"));
    assert!(contains(
        &judge(&closure_row, &expanded("derive-x", "1.0.0", SUM_A, false)),
        "class"
    ));
}

// ---- the union of a run

/// A macro crate `derive-x` that loads `syn-y`, both reviewed.
fn consistent() -> (String, Lock, Vec<Expanded>) {
    let text = row("derive-x", "1.0.0", SUM_A, "proc-macro")
        + &row("syn-y", "2.0.0", SUM_B, "expansion-closure");
    let lock = lock(&[
        lock_entry("derive-x", "1.0.0", Some(SUM_A), &["syn-y"]),
        lock_entry("syn-y", "2.0.0", Some(SUM_B), &[]),
    ]);
    (text, lock, vec![expanded("derive-x", "1.0.0", SUM_A, true)])
}

fn union(text: &str, lock: &Lock, sections: &[MacroSection]) -> Vec<String> {
    let refs: Vec<&MacroSection> = sections.iter().collect();
    union_problems(&rows(text), text, lock, &refs)
}

#[test]
fn a_consistent_run_has_no_problem() {
    let (text, lock, found) = consistent();
    let problems = union(&text, &lock, &[section(&text, found)]);
    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn a_row_no_unit_expands_and_no_closure_holds_is_stale() {
    let (text, lock, found) = consistent();
    let text = text + &row("old", "1.0.0", SUM_C, "proc-macro");
    let lock = Lock::parse(&(lock_text(&lock) + &lock_entry("old", "1.0.0", Some(SUM_C), &[])))
        .expect("lock");
    let problems = union(&text, &lock, &[section(&text, found)]);
    assert!(contains(&problems, "stale row: old 1.0.0"), "{problems:?}");
}

fn lock_text(lock: &Lock) -> String {
    lock.packages
        .iter()
        .map(|package| {
            lock_entry(
                &package.name,
                &package.version,
                package.checksum.as_deref(),
                &package
                    .dependencies
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            )
        })
        .collect()
}

#[test]
fn a_closure_row_that_no_expanded_macro_crate_loads_is_stale() {
    let (text, lock, _) = consistent();
    // `derive-x` is reviewed but nothing expands it: it and the row below it are both stale.
    let other = row("derive-z", "1.0.0", SUM_C, "proc-macro");
    let text = text + &other;
    let lock =
        Lock::parse(&(lock_text(&lock) + &lock_entry("derive-z", "1.0.0", Some(SUM_C), &[])))
            .expect("lock");
    let found = vec![expanded("derive-z", "1.0.0", SUM_C, true)];
    let problems = union(&text, &lock, &[section(&text, found)]);
    assert!(
        contains(&problems, "stale row: derive-x 1.0.0"),
        "{problems:?}"
    );
    assert!(
        contains(&problems, "stale row: syn-y 2.0.0 (expansion-closure)"),
        "{problems:?}"
    );
}

#[test]
fn a_package_in_the_closure_of_an_expanded_macro_crate_needs_a_row() {
    let (_, lock, found) = consistent();
    let text = row("derive-x", "1.0.0", SUM_A, "proc-macro");
    let problems = union(&text, &lock, &[section(&text, found)]);
    assert!(contains(&problems, "unlisted: syn-y 2.0.0"), "{problems:?}");
}

#[test]
fn an_unlisted_and_a_changed_expansion_fail_the_union() {
    let (text, lock, _) = consistent();
    let unlisted = vec![
        expanded("derive-x", "1.0.0", SUM_A, true),
        expanded("evil", "1.0.0", SUM_C, true),
    ];
    assert!(contains(
        &union(&text, &lock, &[section(&text, unlisted)]),
        "unlisted: a macro of evil"
    ));
    let changed = vec![expanded("derive-x", "1.0.0", SUM_C, true)];
    assert!(contains(
        &union(&text, &lock, &[section(&text, changed)]),
        "changed row"
    ));
}

#[test]
fn a_row_the_lock_has_moved_on_from_is_a_changed_row_naming_both() {
    let (text, _, found) = consistent();
    let bumped = lock(&[
        lock_entry("derive-x", "1.0.1", Some(SUM_C), &["syn-y"]),
        lock_entry("syn-y", "2.0.0", Some(SUM_B), &[]),
    ]);
    let problems = union(&text, &bumped, &[section(&text, found)]);
    assert!(
        contains(&problems, "changed row: the row pins derive-x 1.0.0")
            && contains(&problems, "derive-x 1.0.1"),
        "{problems:?}"
    );
    let rechecked = lock(&[
        lock_entry("derive-x", "1.0.0", Some(SUM_C), &["syn-y"]),
        lock_entry("syn-y", "2.0.0", Some(SUM_B), &[]),
    ]);
    let (text, _, found) = consistent();
    let problems = union(&text, &rechecked, &[section(&text, found)]);
    assert!(
        contains(&problems, "changed row") && contains(&problems, SUM_C),
        "{problems:?}"
    );
}

#[test]
fn a_row_for_a_package_the_lock_lost_is_stale() {
    let (text, _, found) = consistent();
    let gone = lock(&[lock_entry("syn-y", "2.0.0", Some(SUM_B), &[])]);
    let problems = union(&text, &gone, &[section(&text, found)]);
    assert!(
        contains(&problems, "stale row: derive-x 1.0.0 is not in Cargo.lock"),
        "{problems:?}"
    );
}

#[test]
fn a_run_that_saw_nothing_or_disagrees_with_the_table_fails() {
    let (text, lock, found) = consistent();
    assert!(contains(
        &union(&text, &lock, &[section(&text, Vec::new())]),
        "saw nothing"
    ));
    let mut wrong_digest = section(&text, found.clone());
    wrong_digest.rows_digest = digest("other rows");
    assert!(contains(
        &union(&text, &lock, &[wrong_digest]),
        "another expanded-macro-crates.toml"
    ));
    let mut wrong_schema = section(&text, found.clone());
    wrong_schema.schema = SCHEMA + 1;
    assert!(contains(
        &union(&text, &lock, &[wrong_schema]),
        "macro schema"
    ));
    let mut collected = section(&text, found.clone());
    collected.judged = false;
    assert!(contains(&union(&text, &lock, &[collected]), "not judged"));
    let mut no_enumeration = section(&text, found);
    no_enumeration.local_expansions = 0;
    assert!(contains(
        &union(&text, &lock, &[no_enumeration]),
        "did not enumerate"
    ));
}

#[test]
fn a_dependency_entry_that_names_two_packages_is_an_error_of_the_run() {
    let text = row("derive-x", "1.0.0", SUM_A, "proc-macro");
    let ambiguous = lock(&[
        lock_entry("derive-x", "1.0.0", Some(SUM_A), &["syn-y"]),
        lock_entry("syn-y", "1.0.0", Some(SUM_B), &[]),
        lock_entry("syn-y", "2.0.0", Some(SUM_C), &[]),
    ]);
    let found = vec![expanded("derive-x", "1.0.0", SUM_A, true)];
    let problems = union(&text, &ambiguous, &[section(&text, found)]);
    assert!(
        contains(&problems, "does not name exactly one package"),
        "{problems:?}"
    );
}

#[test]
fn a_declarative_crate_needs_no_closure() {
    let text = row("decl", "1.0.0", SUM_A, "declarative");
    let lock = lock(&[
        lock_entry("decl", "1.0.0", Some(SUM_A), &["helper"]),
        lock_entry("helper", "1.0.0", Some(SUM_B), &[]),
    ]);
    let found = vec![expanded("decl", "1.0.0", SUM_A, false)];
    let problems = union(&text, &lock, &[section(&text, found)]);
    assert!(problems.is_empty(), "{problems:?}");
}

// ---- the scope of a card run (card PS-1396, SL-HOLD-SPEED2 items 5 and 7, control P6)

fn union_in(text: &str, lock: &Lock, sections: &[MacroSection], scope: &RunScope) -> Vec<String> {
    let refs: Vec<&MacroSection> = sections.iter().collect();
    union_problems_for(&rows(text), text, lock, &refs, scope)
}

fn subset() -> RunScope {
    RunScope::of(["pigeon-sdk".to_owned()])
}

#[test]
fn a_stale_macro_row_is_red_only_on_the_whole_workspace_run() {
    // A procedural-macro row that no unit expands, and a closure row that no expanded crate loads.
    let (text, lock, _) = consistent();
    let text = text + &row("old", "1.0.0", SUM_C, "proc-macro");
    let lock = Lock::parse(&(lock_text(&lock) + &lock_entry("old", "1.0.0", Some(SUM_C), &[])))
        .expect("lock");
    let found = vec![expanded("old", "1.0.0", SUM_C, true)];
    let whole = union_in(
        &text,
        &lock,
        &[section(&text, found.clone())],
        &RunScope::Whole,
    );
    assert!(contains(&whole, "stale row: derive-x 1.0.0"), "{whole:?}");
    assert!(
        contains(&whole, "stale row: syn-y 2.0.0 (expansion-closure)"),
        "{whole:?}"
    );
    assert_eq!(
        union(&text, &lock, &[section(&text, found.clone())]),
        whole,
        "union_problems is the whole workspace"
    );
    let card = union_in(&text, &lock, &[section(&text, found)], &subset());
    assert!(!contains(&card, "stale row"), "{card:?}");
    assert!(card.is_empty(), "{card:?}");
}

#[test]
fn every_other_macro_row_problem_is_red_on_a_subset_run_too() {
    let (text, base_lock, found) = consistent();
    // An expansion without a row (in any package), a changed checksum, a row the lock lost.
    let unlisted = vec![
        expanded("derive-x", "1.0.0", SUM_A, true),
        expanded("derive-w", "1.0.0", SUM_C, true),
    ];
    let lock_with_w =
        Lock::parse(&(lock_text(&base_lock) + &lock_entry("derive-w", "1.0.0", Some(SUM_C), &[])))
            .expect("lock");
    let card = union_in(&text, &lock_with_w, &[section(&text, unlisted)], &subset());
    assert!(
        contains(&card, "unlisted: a macro of derive-w 1.0.0"),
        "{card:?}"
    );
    let changed = vec![expanded("derive-x", "1.0.0", SUM_C, true)];
    let card = union_in(
        &text,
        &base_lock,
        &[section(&text, changed.clone())],
        &subset(),
    );
    assert_eq!(
        card,
        union_in(
            &text,
            &base_lock,
            &[section(&text, changed)],
            &RunScope::Whole
        )
        .into_iter()
        .filter(|problem| !problem.starts_with("stale row"))
        .collect::<Vec<_>>(),
        "the same problems as the gate, its stale rows aside"
    );
    assert_ne!(
        card,
        Vec::<String>::new(),
        "a changed macro row is red on a subset run"
    );
    let gone = lock(&[lock_entry("syn-y", "2.0.0", Some(SUM_B), &[])]);
    let card = union_in(&text, &gone, &[section(&text, found.clone())], &subset());
    assert!(
        contains(&card, "stale row: derive-x 1.0.0 is not in Cargo.lock"),
        "{card:?}"
    );
    let card = union_in(&text, &base_lock, &[section(&text, Vec::new())], &subset());
    assert!(contains(&card, "saw nothing"), "{card:?}");
}
