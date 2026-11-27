// SPDX-License-Identifier: AGPL-3.0-only
//! The suppression-site rule on planted facts: each escape E1-E17 of PS-833 as the facts the driver
//! would file for it, and the rule that must refuse it. The driver's fixture workspaces plant the same
//! escapes in real code (`tools/guards/keylint/driver/tests/suppressions.rs`).

use super::*;
use crate::report::UnitReport;
use crate::unit_graph::RunScope;

const PIN: &str = "21b707e3f97e0b522ebd2f277a862339625ad83f";
const OBSERVE_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ARGON_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const OTHER_DIGEST: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn table_text() -> String {
    format!(
        "row pigeon-sdk src/profile/own_observation.rs disallowed_methods\n\
         site profile::own_observation::{{impl}}#1::observe let_statement {OBSERVE_DIGEST}\n\
         row pigeon-crypto src/kdf/derivation.rs disallowed_types\n\
         site kdf::derivation::argon2id fn_item {ARGON_DIGEST}\n\
         gated pigeon-crypto src/keys/mod.rs disallowed_types keys\n\
         gated pigeon-crypto src/keys/mod.rs disallowed_methods keys\n"
    )
}

fn table() -> Table {
    Table::parse(&table_text()).expect("table")
}

fn observe_entry() -> Entry {
    Entry {
        file: "src/profile/own_observation.rs".to_owned(),
        start: 100,
        lint: "clippy::disallowed_methods".to_owned(),
        level: "expect".to_owned(),
        kind: "let_statement".to_owned(),
        owner: "profile::own_observation::{impl}#1::observe".to_owned(),
        digest: OBSERVE_DIGEST.to_owned(),
        reason: true,
        inner: false,
        from_expansion: false,
        foreign_code: Vec::new(),
    }
}

fn argon_entry() -> Entry {
    Entry {
        file: "src/kdf/derivation.rs".to_owned(),
        start: 10,
        lint: "clippy::disallowed_types".to_owned(),
        level: "expect".to_owned(),
        kind: "fn_item".to_owned(),
        owner: "kdf::derivation::argon2id".to_owned(),
        digest: ARGON_DIGEST.to_owned(),
        reason: true,
        inner: false,
        from_expansion: false,
        foreign_code: Vec::new(),
    }
}

fn gated_entry(lint: &str) -> Entry {
    Entry {
        file: "src/keys/mod.rs".to_owned(),
        start: 0,
        lint: format!("clippy::{lint}"),
        level: "allow".to_owned(),
        kind: "module".to_owned(),
        owner: "keys".to_owned(),
        digest: String::new(),
        reason: true,
        inner: true,
        from_expansion: false,
        foreign_code: Vec::new(),
    }
}

fn parsed(file: &str, methods: u32, types: u32) -> ParsedFile {
    ParsedFile {
        methods,
        types,
        ..ParsedFile::new(file)
    }
}

fn report(package: &str, entry: &str, test: bool, section: SuppressionSection) -> UnitReport {
    UnitReport {
        package: package.to_owned(),
        entry: entry.to_owned(),
        test,
        crate_name: package.replace('-', "_"),
        features: Vec::new(),
        violations: 0,
        adapter: None,
        suppressions: section,
        macros: crate::macro_origin::MacroSection::empty(""),
        random: crate::random_report::RandomSection::default(),
    }
}

fn section(entries: Vec<Entry>, parsed: Vec<ParsedFile>) -> SuppressionSection {
    SuppressionSection {
        entries,
        parsed,
        ..SuppressionSection::empty(PIN, &table_text())
    }
}

/// The reports a clean workspace files: the sdk and crypto libraries, each once, with the pinned
/// sites and the parser counts the table expects.
fn clean_reports() -> Vec<UnitReport> {
    vec![
        report(
            "pigeon-sdk",
            "src/lib.rs",
            false,
            section(
                vec![observe_entry()],
                vec![parsed("src/profile/own_observation.rs", 1, 0)],
            ),
        ),
        report(
            "pigeon-crypto",
            "src/lib.rs",
            false,
            section(
                vec![
                    argon_entry(),
                    gated_entry("disallowed_types"),
                    gated_entry("disallowed_methods"),
                ],
                vec![parsed("src/kdf/derivation.rs", 0, 1)],
            ),
        ),
    ]
}

fn union(reports: &[UnitReport]) -> Vec<String> {
    union_problems(&table(), &table_text(), PIN, reports)
}

fn judged(entry: &Entry) -> Vec<String> {
    let table = table();
    let package = if entry.file.starts_with("src/profile") {
        "pigeon-sdk"
    } else {
        "pigeon-crypto"
    };
    UnitJudge::new(&table, package).judge(entry)
}

fn mentions(problems: &[String], needle: &str) -> bool {
    problems.iter().any(|problem| problem.contains(needle))
}

#[test]
fn a_clean_workspace_has_no_problem() {
    assert_eq!(union(&clean_reports()), Vec::<String>::new());
    assert_eq!(judged(&observe_entry()), Vec::<String>::new());
    assert_eq!(judged(&argon_entry()), Vec::<String>::new());
}

#[test]
fn e1_a_second_expect_in_a_row_file_is_not_pinned() {
    let second = Entry {
        start: 900,
        owner: "profile::own_observation::{impl}#1::another".to_owned(),
        digest: OTHER_DIGEST.to_owned(),
        ..observe_entry()
    };
    let table = table();
    let mut judge = UnitJudge::new(&table, "pigeon-sdk");
    assert_eq!(judge.judge(&observe_entry()), Vec::<String>::new());
    assert!(mentions(&judge.judge(&second), "R1: no pinned site"));
    let mut reports = clean_reports();
    reports[0].suppressions.entries.push(second);
    assert!(mentions(&union(&reports), "R2: row"));
}

#[test]
fn e2_an_expect_moved_to_another_function_changes_the_owner() {
    let moved = Entry {
        owner: "profile::own_observation::{impl}#1::elsewhere".to_owned(),
        ..observe_entry()
    };
    assert!(mentions(&judged(&moved), "no pinned site has the owner"));
}

#[test]
fn e3_and_e4_a_suppression_of_methods_on_anything_but_a_statement_is_refused() {
    for kind in [
        "fn_item",
        "impl_fn",
        "trait_fn_with_body",
        "module",
        "impl",
        "crate_root",
        "other_item",
        "block",
        "expression",
    ] {
        let entry = Entry {
            kind: kind.to_owned(),
            ..observe_entry()
        };
        assert!(mentions(&judged(&entry), "R3:"), "{kind}");
    }
}

#[test]
fn e4_an_inner_attribute_is_refused_even_on_a_statement_kind() {
    let inner = Entry {
        inner: true,
        ..observe_entry()
    };
    assert!(mentions(&judged(&inner), "inner attribute"));
}

#[test]
fn e5_an_expect_in_a_nested_function_has_the_nested_owner() {
    let nested = Entry {
        owner: "profile::own_observation::{impl}#1::observe::helper".to_owned(),
        ..observe_entry()
    };
    assert!(mentions(&judged(&nested), "no pinned site has the owner"));
}

#[test]
fn e6_a_changed_node_changes_the_digest_and_names_what_differs() {
    let changed = Entry {
        digest: OTHER_DIGEST.to_owned(),
        ..observe_entry()
    };
    let problems = judged(&changed);
    assert!(mentions(&problems, "the node changed"));
    let mut reports = clean_reports();
    reports[0].suppressions.entries = vec![changed];
    let problems = union(&reports);
    assert!(
        mentions(&problems, "pins `profile::own_observation"),
        "{problems:?}"
    );
    assert!(mentions(&problems, "meets a site it does not pin"));
}

#[test]
fn the_digest_covers_the_text_and_what_the_node_resolves_to() {
    let resolved = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    };
    let base = node_digest("let a = f();", &resolved(&["krate::f"]));
    assert_eq!(base.len(), 64);
    assert_eq!(base, node_digest("let a = f();", &resolved(&["krate::f"])));
    assert_ne!(base, node_digest("let a = g();", &resolved(&["krate::f"])));
    assert_ne!(base, node_digest("let a = f();", &resolved(&["krate::g"])));
    assert_ne!(base, node_digest("let a = f();", &resolved(&[])));
    assert_ne!(
        node_digest("a", &resolved(&["b"])),
        node_digest("ab", &resolved(&[])),
        "the text and the definitions cannot trade bytes"
    );
}

#[test]
fn e7_code_inside_the_node_that_is_not_its_own_text_is_refused() {
    let entry = Entry {
        foreign_code: vec!["macro `mine` of this crate".to_owned()],
        ..observe_entry()
    };
    assert!(mentions(&judged(&entry), "A1:"));
}

#[test]
fn e8_allow_and_warn_are_refused_where_expect_is_pinned() {
    for level in ["allow", "warn", "force_warn", "deny"] {
        let entry = Entry {
            level: level.to_owned(),
            ..observe_entry()
        };
        assert!(mentions(&judged(&entry), "R4:"), "{level}");
    }
    let no_reason = Entry {
        reason: false,
        ..observe_entry()
    };
    assert!(mentions(&judged(&no_reason), "no `reason"));
}

#[test]
fn e10_an_attribute_from_a_macro_expansion_is_refused() {
    let entry = Entry {
        from_expansion: true,
        ..observe_entry()
    };
    assert!(mentions(&judged(&entry), "R5:"));
}

#[test]
fn e11_groups_and_old_names_are_refused_everywhere() {
    for lint in [
        "clippy::all",
        "clippy::style",
        "warnings",
        "all",
        "style",
        "clippy::disallowed_method",
        "disallowed_methods",
    ] {
        let entry = Entry {
            lint: lint.to_owned(),
            ..observe_entry()
        };
        assert!(mentions(&judged(&entry), "R4:"), "{lint}");
    }
}

#[test]
fn e12_a_second_attribute_on_one_pinned_node_is_refused() {
    let table = table();
    let mut judge = UnitJudge::new(&table, "pigeon-sdk");
    assert_eq!(judge.judge(&observe_entry()), Vec::<String>::new());
    let again = Entry {
        start: 140,
        ..observe_entry()
    };
    assert!(mentions(&judge.judge(&again), "already used"));
}

#[test]
fn e12_a_lint_named_twice_in_one_attribute_is_two_entries_and_only_one_is_pinned() {
    let table = table();
    let mut judge = UnitJudge::new(&table, "pigeon-sdk");
    assert_eq!(judge.judge(&observe_entry()), Vec::<String>::new());
    // The driver files one entry per lint entry; the twin has the same attribute offset and lint.
    let twin = judge.judge(&observe_entry());
    assert!(mentions(&twin, "E16"), "{twin:?}");
    assert!(mentions(&twin, "already used"), "{twin:?}");
}

#[test]
fn e14_equal_reason_text_in_two_functions_is_still_two_sites() {
    // The reason is not part of a site: two attributes with the same reason are two entries, and a row
    // that pins one admits one.
    let other_function = Entry {
        start: 500,
        owner: "profile::own_observation::{impl}#1::second".to_owned(),
        digest: OTHER_DIGEST.to_owned(),
        ..observe_entry()
    };
    let mut reports = clean_reports();
    reports[0].suppressions.entries.push(other_function);
    assert!(mentions(&union(&reports), "R2: row"));
}

#[test]
fn e15_a_file_compiled_into_several_units_counts_once() {
    let mut reports = clean_reports();
    for index in 0..5 {
        reports.push(report(
            "pigeon-sdk",
            &format!("tests/case_{index}.rs"),
            true,
            section(
                vec![observe_entry()],
                vec![parsed("src/profile/own_observation.rs", 1, 0)],
            ),
        ));
    }
    assert_eq!(union(&reports), Vec::<String>::new());
}

#[test]
fn e16_the_same_attribute_twice_in_one_unit_is_refused() {
    let table = table();
    let mut judge = UnitJudge::new(&table, "pigeon-sdk");
    let first = Entry {
        owner: "profile::own_observation::{impl}#1::observe".to_owned(),
        ..observe_entry()
    };
    let second_owner = Entry {
        owner: "profile::second_module::{impl}#1::observe".to_owned(),
        ..observe_entry()
    };
    assert_eq!(judge.judge(&first), Vec::<String>::new());
    assert!(mentions(&judge.judge(&second_owner), "E16"));
}

#[test]
fn e17_an_expect_in_a_test_module_counts_when_the_test_unit_compiles_it() {
    let test_site = Entry {
        start: 700,
        owner: "kdf::derivation::tests::vector".to_owned(),
        kind: "fn_item".to_owned(),
        digest: OTHER_DIGEST.to_owned(),
        lint: "clippy::disallowed_types".to_owned(),
        file: "src/kdf/derivation.rs".to_owned(),
        ..argon_entry()
    };
    let mut reports = clean_reports();
    reports.push(report(
        "pigeon-crypto",
        "src/lib.rs",
        true,
        section(
            vec![
                argon_entry(),
                test_site,
                gated_entry("disallowed_types"),
                gated_entry("disallowed_methods"),
            ],
            vec![parsed("src/kdf/derivation.rs", 0, 2)],
        ),
    ));
    let problems = union(&reports);
    assert!(mentions(&problems, "R2: row"), "{problems:?}");
    assert!(mentions(&problems, "R6:"), "{problems:?}");
}

#[test]
fn e9_a_site_the_compiler_never_saw_is_found_by_the_parser_pass() {
    // `#[cfg(windows)] #[expect(...)] let ...` in the row file: the HIR of a host unit holds one
    // site, the parser finds two.
    let mut reports = clean_reports();
    reports[0].suppressions.parsed = vec![parsed("src/profile/own_observation.rs", 2, 0)];
    let problems = union(&reports);
    assert!(
        mentions(&problems, "R6: the parser found 2"),
        "{problems:?}"
    );
}

#[test]
fn e9_a_pinned_site_behind_a_cfg_no_run_enables_is_a_stale_row() {
    let mut reports = clean_reports();
    reports[0].suppressions.entries.clear();
    let problems = union(&reports);
    assert!(
        mentions(&problems, "no analysed unit compiled"),
        "{problems:?}"
    );
}

#[test]
fn e10_the_parser_pass_refuses_a_suppression_inside_a_macro_and_a_mention() {
    let mut reports = clean_reports();
    reports[0].suppressions.parsed = vec![ParsedFile {
        in_macro: 1,
        ..parsed("src/profile/own_observation.rs", 1, 0)
    }];
    assert!(mentions(&union(&reports), "inside a macro"));
    reports[0].suppressions.parsed = vec![ParsedFile {
        mentions: 1,
        ..parsed("src/profile/own_observation.rs", 1, 0)
    }];
    assert!(mentions(&union(&reports), "mention"));
    reports[0].suppressions.parsed = vec![ParsedFile {
        refused: 1,
        ..parsed("src/profile/own_observation.rs", 1, 0)
    }];
    assert!(mentions(&union(&reports), "refused name"));
}

#[test]
fn the_parser_pass_holds_the_lint_a_row_file_has_no_row_for() {
    let mut reports = clean_reports();
    reports[0].suppressions.parsed = vec![parsed("src/profile/own_observation.rs", 1, 1)];
    assert!(mentions(
        &union(&reports),
        "`disallowed_types` suppression(s) in src/profile"
    ));
}

#[test]
fn e13_a_renamed_file_leaves_a_stale_row_and_a_site_without_a_row() {
    let mut reports = clean_reports();
    let moved = Entry {
        file: "src/profile/own_observation_renamed.rs".to_owned(),
        ..observe_entry()
    };
    reports[0].suppressions.entries = vec![moved];
    let problems = union(&reports);
    assert!(
        mentions(&problems, "no analysed unit compiled"),
        "{problems:?}"
    );
    assert!(
        mentions(&problems, "R1: 1 suppression site(s)"),
        "{problems:?}"
    );
}

#[test]
fn a_file_with_a_row_but_no_parser_record_is_a_problem() {
    let mut reports = clean_reports();
    reports[0].suppressions.parsed.clear();
    assert!(mentions(&union(&reports), "parser pass did not read"));
}

#[test]
fn a_package_with_rows_but_no_report_cannot_be_judged() {
    let reports = vec![clean_reports().remove(1)];
    let problems = union(&reports);
    assert!(
        mentions(&problems, "no unit of pigeon-sdk filed a report"),
        "{problems:?}"
    );
}

#[test]
fn units_that_disagree_about_one_attribute_are_a_problem() {
    let mut reports = clean_reports();
    let changed = Entry {
        digest: OTHER_DIGEST.to_owned(),
        ..observe_entry()
    };
    reports.push(report(
        "pigeon-sdk",
        "src/lib.rs",
        true,
        section(
            vec![changed],
            vec![parsed("src/profile/own_observation.rs", 1, 0)],
        ),
    ));
    assert!(mentions(&union(&reports), "units disagree"));
}

#[test]
fn units_that_disagree_about_what_the_parser_found_are_a_problem() {
    let mut reports = clean_reports();
    reports.push(report(
        "pigeon-sdk",
        "src/lib.rs",
        true,
        section(
            vec![observe_entry()],
            vec![parsed("src/profile/own_observation.rs", 2, 0)],
        ),
    ));
    assert!(mentions(
        &union(&reports),
        "disagree on what the parser found"
    ));
}

#[test]
fn r7_a_report_of_another_schema_driver_or_table_fails() {
    let mut reports = clean_reports();
    reports[0].suppressions.schema = SCHEMA + 1;
    assert!(mentions(&union(&reports), "has schema"));
    let mut reports = clean_reports();
    reports[0].suppressions.driver = "0".repeat(40);
    assert!(mentions(&union(&reports), "driver built with rustc"));
    let mut reports = clean_reports();
    reports[0].suppressions.rows_digest = text_digest("another table");
    assert!(mentions(
        &union(&reports),
        "another table than the one checked in"
    ));
}

#[test]
fn r7_no_report_at_all_fails() {
    assert_eq!(union(&[]).len(), 1);
}

#[test]
fn r7_an_unknown_node_kind_fails_closed() {
    let entry = Entry {
        kind: "statement".to_owned(),
        ..observe_entry()
    };
    assert!(mentions(&judged(&entry), "R7: unknown node kind"));
}

#[test]
fn r7_a_recorded_entry_that_names_no_guarded_lint_fails() {
    let entry = Entry {
        lint: "clippy::too_many_lines".to_owned(),
        ..observe_entry()
    };
    assert!(mentions(&judged(&entry), "R7:"));
}

#[test]
fn the_gated_entries_of_the_key_adapter_are_accepted_exactly_once_and_only_there() {
    assert_eq!(
        judged(&gated_entry("disallowed_types")),
        Vec::<String>::new()
    );
    for broken in [
        Entry {
            file: "src/keys/curve.rs".to_owned(),
            ..gated_entry("disallowed_types")
        },
        Entry {
            owner: "keys::curve".to_owned(),
            ..gated_entry("disallowed_types")
        },
        Entry {
            level: "expect".to_owned(),
            ..gated_entry("disallowed_types")
        },
        Entry {
            inner: false,
            ..gated_entry("disallowed_types")
        },
        Entry {
            reason: false,
            ..gated_entry("disallowed_types")
        },
        Entry {
            from_expansion: true,
            ..gated_entry("disallowed_types")
        },
        Entry {
            kind: "block".to_owned(),
            ..gated_entry("disallowed_types")
        },
    ] {
        assert!(!judged(&broken).is_empty(), "{broken:?}");
    }
    let mut reports = clean_reports();
    reports[1]
        .suppressions
        .entries
        .retain(|entry| entry.lint != "clippy::disallowed_methods");
    assert!(mentions(&union(&reports), "seen 0 times"));
    let mut reports = clean_reports();
    let twin = Entry {
        start: 50,
        ..gated_entry("disallowed_types")
    };
    reports[1].suppressions.entries.push(twin);
    assert!(mentions(&union(&reports), "seen 2 times"));
}

#[test]
fn lint_paths_are_classified_by_their_segments_and_not_their_spacing() {
    use LintClass::{Group, Guarded, Other, Renamed};
    for (path, class) in [
        ("clippy::disallowed_methods", Guarded(GuardedLint::Methods)),
        ("clippy :: disallowed_types", Guarded(GuardedLint::Types)),
        ("clippy::disallowed_method", Renamed),
        ("clippy::disallowed_type", Renamed),
        ("disallowed_methods", Renamed),
        ("disallowed_type", Renamed),
        ("clippy::all", Group),
        ("clippy::style", Group),
        ("warnings", Group),
        // A bare name is read by rustc as the clippy group (SL-PS833 F1).
        ("all", Group),
        ("style", Group),
        (" style ", Group),
        ("pedantic", Other),
        ("other::style", Other),
        ("clippy::pedantic", Other),
        ("clippy::disallowed_names", Other),
        ("dead_code", Other),
        ("other::disallowed_methods", Other),
        ("", Other),
    ] {
        assert_eq!(classify_lint_path(path), class, "{path:?}");
    }
}

#[test]
fn a_parsed_attribute_named_like_a_lint_level_stops_the_run() {
    for hiding in [
        "AllowLints { .. }",
        "Expect(x)",
        "Warn",
        "LintLevel { level: Allow }",
        "ForceWarn",
        "Deny",
        "Forbid",
    ] {
        assert!(parsed_attribute_hides_a_lint_level(hiding), "{hiding}");
    }
    for benign in [
        "AllowInternalUnstable([], x)",
        "AllowInternalUnsafe(x)",
        "Inline(Hint, x)",
        "DocComment { .. }",
        "RustcAllowConstFnUnstable([], x)",
        "RustcLintQueryInstability",
        "",
    ] {
        assert!(!parsed_attribute_hides_a_lint_level(benign), "{benign}");
    }
}

#[test]
fn the_parser_counts_each_entry_by_lint_and_by_where_it_stands() {
    let mut counts = ParsedFile::new("src/a.rs");
    counts.record_entry("clippy::disallowed_methods", false);
    counts.record_entry("clippy::disallowed_methods", false);
    counts.record_entry("clippy::disallowed_types", false);
    counts.record_entry("clippy::disallowed_types", true);
    counts.record_entry("clippy::all", false);
    counts.record_entry("clippy::disallowed_type", false);
    counts.record_entry("clippy::pedantic", false);
    counts.record_entry("style", false);
    counts.record_entry("all", true);
    assert_eq!(
        (
            counts.methods,
            counts.types,
            counts.refused,
            counts.in_macro
        ),
        (2, 1, 4, 1)
    );
    assert_eq!(counts.count(GuardedLint::Methods), 2);
}

#[test]
fn the_guarded_names_are_the_current_and_the_old_ones() {
    for name in [
        "disallowed_methods",
        "disallowed_types",
        "disallowed_method",
        "disallowed_type",
    ] {
        assert!(is_guarded_name(name), "{name}");
    }
    for name in ["disallowed_names", "all", "disallowed_typess"] {
        assert!(!is_guarded_name(name), "{name}");
    }
}

#[test]
fn a_report_without_the_suppression_section_or_with_an_unknown_key_is_malformed() {
    let good = serde_json::to_value(&clean_reports()[0]).expect("json");
    assert!(serde_json::from_value::<UnitReport>(good.clone()).is_ok());
    let mut without = good.clone();
    without
        .as_object_mut()
        .expect("object")
        .remove("suppressions");
    assert!(serde_json::from_value::<UnitReport>(without).is_err());
    let mut unknown_field = good.clone();
    unknown_field["suppressions"]["entries"][0]["colour"] = serde_json::json!("red");
    assert!(serde_json::from_value::<UnitReport>(unknown_field).is_err());
    let mut unknown_section_key = good;
    unknown_section_key["suppressions"]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<UnitReport>(unknown_section_key).is_err());
}

#[test]
fn a_stage_with_fewer_or_more_runs_than_required_is_refused() {
    assert_eq!(
        run_count_problems(REQUIRED_PLAIN_RUNS, REQUIRED_WASM_RUNS),
        Vec::<String>::new()
    );
    // Five folders in total are not enough when they are not four plain runs and one wasm run.
    for (plain, wasm) in [
        (0, 0),
        (REQUIRED_PLAIN_RUNS - 1, REQUIRED_WASM_RUNS),
        (REQUIRED_PLAIN_RUNS + 1, REQUIRED_WASM_RUNS),
        (REQUIRED_PLAIN_RUNS + 1, 0),
        (REQUIRED_PLAIN_RUNS, 0),
        (REQUIRED_PLAIN_RUNS, REQUIRED_WASM_RUNS + 1),
        (REQUIRED_PLAIN_RUNS - 1, REQUIRED_WASM_RUNS + 1),
    ] {
        let problems = run_count_problems(plain, wasm);
        assert!(
            mentions(&problems, "partial run"),
            "{plain}+{wasm}: {problems:?}"
        );
    }
}

// ---- the scope of a card run (card PS-1396, SL-HOLD-SPEED2 items 5 and 7, control P6)

fn scope(names: &[&str]) -> RunScope {
    RunScope::of(names.iter().map(|name| (*name).to_owned()))
}

fn union_in(reports: &[UnitReport], names: &[&str]) -> Vec<String> {
    union_problems_for(&table(), &table_text(), PIN, reports, &scope(names))
}

const STALE: &str = "which no analysed unit compiled";

#[test]
fn a_stale_row_of_an_untouched_crate_is_red_on_the_whole_workspace_run_and_deferred_on_a_subset() {
    // No unit compiles the sdk site any more: its row is stale.
    let mut reports = clean_reports();
    reports[0].suppressions.entries.clear();
    assert!(mentions(&union(&reports), STALE), "the gate");
    assert!(
        mentions(&union_in(&reports, &["pigeon-sdk"]), STALE),
        "a subset that selects the sdk judges its rows"
    );
    let crypto = union_in(&reports, &["pigeon-crypto"]);
    assert!(!mentions(&crypto, STALE), "{crypto:?}");
    assert_eq!(
        deferred_packages(&table(), &scope(&["pigeon-crypto"])),
        vec!["pigeon-sdk".to_owned()]
    );
    assert_eq!(
        deferred_packages(&table(), &scope(&["pigeon-sdk"])),
        vec!["pigeon-crypto".to_owned()]
    );
    assert_eq!(
        deferred_packages(&table(), &RunScope::Whole),
        Vec::<String>::new()
    );
    // A package outside the subset that filed no report at all is deferred too; the gate still needs its report.
    let crypto_only = vec![clean_reports().remove(1)];
    assert_eq!(
        union_in(&crypto_only, &["pigeon-crypto"]),
        Vec::<String>::new()
    );
    assert!(mentions(
        &union(&crypto_only),
        "no unit of pigeon-sdk filed a report"
    ));
    assert!(mentions(
        &union_in(&crypto_only, &["pigeon-sdk"]),
        "no unit of pigeon-sdk filed a report"
    ));
}

#[test]
fn an_unlisted_site_outside_the_subset_is_red() {
    let unlisted = Entry {
        file: "src/profile/new_file.rs".to_owned(),
        owner: "profile::new_file::f".to_owned(),
        ..observe_entry()
    };
    let changed = Entry {
        digest: OTHER_DIGEST.to_owned(),
        ..observe_entry()
    };
    for names in [
        &["pigeon-crypto"][..],
        &["pigeon-sdk"][..],
        &["pigeon-cli"][..],
    ] {
        let mut reports = clean_reports();
        reports[0].suppressions.entries.push(unlisted.clone());
        let problems = union_in(&reports, names);
        assert!(
            mentions(&problems, "have no row"),
            "{names:?}: {problems:?}"
        );
        let mut reports = clean_reports();
        reports[0].suppressions.entries = vec![changed.clone()];
        let problems = union_in(&reports, names);
        assert!(
            mentions(&problems, "meets a site it does not pin"),
            "{names:?}: {problems:?}"
        );
    }
}

#[test]
fn the_gated_pair_of_the_adapter_is_judged_when_the_crypto_crate_is_selected() {
    let mut reports = clean_reports();
    reports[1]
        .suppressions
        .entries
        .retain(|entry| entry.level != "allow");
    let whole = union(&reports);
    assert!(!whole.is_empty(), "the gate");
    assert_eq!(
        union_in(&reports, &["pigeon-crypto"]),
        whole,
        "a subset that selects the crypto crate judges the gated pair as the gate does"
    );
    assert_eq!(
        union_in(&reports, &["pigeon-sdk"]),
        Vec::<String>::new(),
        "deferred"
    );
}

#[test]
fn the_parser_counts_of_a_selected_package_are_judged_and_the_others_deferred() {
    let mut reports = clean_reports();
    reports[0].suppressions.parsed = vec![parsed("src/profile/own_observation.rs", 2, 0)];
    assert!(mentions(&union(&reports), "R6:"));
    assert!(mentions(&union_in(&reports, &["pigeon-sdk"]), "R6:"));
    assert!(!mentions(&union_in(&reports, &["pigeon-crypto"]), "R6:"));
}

#[test]
fn the_wasm_run_is_required_exactly_when_the_platform_crate_is_selected() {
    let platform = scope(&[WASM_PACKAGE]);
    let others = scope(&["pigeon-sdk", "pigeon-crypto"]);
    for (scope, wasm_runs) in [
        (&RunScope::Whole, REQUIRED_WASM_RUNS),
        (&platform, REQUIRED_WASM_RUNS),
        (&others, 0),
    ] {
        assert_eq!(
            run_count_problems_for(REQUIRED_PLAIN_RUNS, wasm_runs, scope),
            Vec::<String>::new(),
            "{scope:?}"
        );
        for (plain, wasm) in [
            (REQUIRED_PLAIN_RUNS, wasm_runs + 1),
            (REQUIRED_PLAIN_RUNS - 1, wasm_runs),
            (REQUIRED_PLAIN_RUNS + 1, wasm_runs),
        ] {
            assert!(
                mentions(&run_count_problems_for(plain, wasm, scope), "partial run"),
                "{scope:?} {plain}+{wasm}"
            );
        }
    }
    assert!(mentions(
        &run_count_problems_for(REQUIRED_PLAIN_RUNS, 0, &platform),
        "partial run"
    ));
    assert!(mentions(
        &run_count_problems_for(REQUIRED_PLAIN_RUNS, 0, &RunScope::Whole),
        "partial run"
    ));
}
