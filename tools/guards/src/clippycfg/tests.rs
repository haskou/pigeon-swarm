// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the clippy-cfg rule: one planted case per form of the escape, and a corpus that
//! must pass. The same rule over whole fixture workspaces is in `tests/clippy_cfg.rs`.

use super::{manifest_findings, scripts, source_findings, source_findings_with_gates};
use std::collections::BTreeMap;

fn lines(src: &str, build_script: bool) -> Vec<usize> {
    source_findings(src, build_script)
        .iter()
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn every_cfg_form_that_names_the_atom_is_found() {
    // The attribute and macro forms of the card, nested, spaced and raw.
    for (name, src) in [
        ("cfg", "#[cfg(clippy)]\nfn f() {}"),
        ("cfg not", "#[cfg(not(clippy))]\nfn f() {}"),
        (
            "cfg nested",
            "#[cfg(any(unix, all(not(clippy), test)))]\nfn f() {}",
        ),
        ("inner cfg", "#![cfg(clippy)]"),
        ("cfg_attr", "#[cfg_attr(clippy, derive(Debug))]\nstruct S;"),
        (
            "nested cfg_attr",
            "#[cfg_attr(test, cfg_attr(not(clippy), allow(dead_code)))]\nfn f() {}",
        ),
        ("cfg!", "fn g() -> bool { cfg!(clippy) }"),
        ("cfg! spaced", "fn g() -> bool { cfg ! ( not ( clippy ) ) }"),
        ("raw identifier", "#[cfg(r#clippy)]\nfn f() {}"),
        ("key of a pair", "#[cfg(clippy = \"x\")]\nfn f() {}"),
        (
            "multi-line",
            "#[cfg(\n    not(\n        clippy\n    )\n)]\nfn f() {}",
        ),
        (
            "cfg_select",
            "cfg_select! { clippy => { fn f() {} } _ => { fn f() {} } }",
        ),
        (
            "cfg_if",
            "cfg_if::cfg_if! { if #[cfg(clippy)] { fn f() {} } else { fn f() {} } }",
        ),
    ] {
        assert_eq!(source_findings(src, false).len(), 1, "{name}: {src}");
    }
}

#[test]
fn a_macro_that_takes_the_name_from_its_arguments_is_found() {
    // `$p:meta` forwarded into `#[cfg($p)]`: the call site names the atom.
    let meta = "macro_rules! n { ($p:meta) => { #[cfg($p)] fn f() {} }; }\nn!(not(clippy));";
    assert_eq!(lines(meta, false), vec![2]);
    // A matcher that spells the atom (one finding per line and reason), and the call that carries it.
    let matcher = "macro_rules! m { (clippy) => { #[cfg(clippy)] fn f() {} }; }\nm!(clippy);";
    assert_eq!(lines(matcher, false), vec![1, 2]);
    // A call inside a call.
    assert_eq!(lines("outer!(inner!(not(clippy)));", false), vec![1]);
    // A bracket call and a brace call.
    assert_eq!(lines("v![clippy];\nw! { clippy }", false), vec![1, 2]);
}

#[test]
fn a_lint_path_in_the_arguments_of_a_macro_call_is_found() {
    // Probed with rustc 1.99.1: `m!(clippy::x)` against `($h:ident :: $($r:tt)*) => { #[cfg($h)] … }`
    // compiles to `#[cfg(clippy)]`, so a path is not safe where a macro can read it.
    let split =
        "macro_rules! m { ($h:ident :: $($r:tt)*) => { #[cfg($h)] fn f() {} }; }\nm!(clippy::x);";
    assert_eq!(lines(split, false), vec![2]);
    let wrapped = "m!(allow(clippy::needless_return));";
    assert_eq!(lines(wrapped, false), vec![1]);
    let attribute_in_call = "proptest! {\n    #[allow(clippy::unwrap_used)]\n    fn t() {}\n}";
    assert_eq!(lines(attribute_in_call, false), vec![2]);
    let message = &source_findings(split, false)[0].detail;
    assert!(
        message.contains("outside every macro call and macro definition"),
        "{message}"
    );
}

#[test]
fn any_other_use_of_the_identifier_is_found() {
    for src in [
        "fn clippy() {}",
        "fn f() { let clippy = 1; }",
        "fn f(x: X) { x.clippy(); }",
        "use clippy as c;",
        "fn f() { stringify!(clippy); }",
        "macro_rules! m { ($clippy:ident) => {}; }",
        "macro_rules! m { (clippy::$x:ident) => {}; }",
        "#[allow(clippy::)]\nfn f() {}",
        "#[allow(clippy)]\nfn f() {}",
        // The narrowed form (PS-845 round 2): a tool attribute is allowed as its own attribute
        // only, a lint path only as an item of a level call in attribute position.
        "#[cfg_attr(test, clippy::msrv = \"1.99\")]\nfn f() {}",
        "#[my_attr(allow(clippy::x))]\nfn f() {}",
        "#[cfg_attr(test, wrap(allow(clippy::x)))]\nfn f() {}",
        "#[cfg_attr(allow(clippy::x), derive(Debug))]\nstruct S;",
        "#[allow(wrap(clippy::x))]\nfn f() {}",
        "#[doc = clippy::x]\nfn f() {}",
        "#[allow(clippy::x)] clippy::y",
        "fn f() { let _ = (clippy::x,); }",
    ] {
        assert!(!source_findings(src, false).is_empty(), "{src}");
    }
}

#[test]
fn a_lint_path_in_a_macro_definition_is_found() {
    // A matcher can take the path apart and a substituted `!` can turn the body into a call, so no
    // `clippy` may stand in any macro text (probed with rustc 1.99.1).
    for (name, src) in [
        (
            "macro_rules body",
            "macro_rules! m { () => { #[allow(clippy::needless_return)] fn g() {} }; }",
        ),
        (
            "bang substitution",
            "macro_rules! call { ($m:ident $b:tt $($a:tt)*) => { $m $b ($($a)*) }; }\ncall!(split ! clippy::x);",
        ),
        (
            "bang substitution in the body",
            "macro_rules! call { ($m:ident $b:tt) => { $m $b (clippy::x) }; }",
        ),
        (
            "parenthesized macro_rules",
            "macro_rules! m ( () => { #[allow(clippy::x)] fn g() {} } );",
        ),
        (
            "macro_attr rule",
            "macro_rules! a { attr() ($($t:tt)*) => { #[allow(clippy::x)] $($t)* }; }",
        ),
        (
            "macro item",
            "pub macro m($h:ident) { #[allow(clippy::x)] fn g() {} }",
        ),
        (
            "macro item with a block body",
            "macro m { () => { clippy::x } }",
        ),
        (
            "attribute macro call",
            "#[my_attr(allow(clippy::x))]\nfn f() {}",
        ),
    ] {
        assert!(!source_findings(src, false).is_empty(), "{name}: {src}");
    }
}

#[test]
fn lint_paths_outside_macro_calls_pass() {
    let src = r#"
#![allow(clippy::all, clippy::pedantic)]
#![cfg_attr(test, allow(clippy::unwrap_used, reason = "tests"))]
#[allow(clippy::disallowed_types)]
#[expect(clippy::too_many_lines, reason = "x")]
#[warn(::clippy::style)]
#[deny(clippy :: needless_return)]
#[clippy::cognitive_complexity = "30"]
#![clippy::msrv = "1.99"]
fn f() {}
"#;
    assert!(
        source_findings(src, false).is_empty(),
        "{:?}",
        source_findings(src, false)
    );
}

#[test]
fn comments_and_other_names_pass() {
    let src = r##"
// #[cfg(clippy)]
/// Never write `#[cfg(not(clippy))]` here.
/* #![cfg(clippy)] */
const A: &str = "#[cfg(clipp)]";
const B: &str = r#"cfg!(clippyx)"#;
#[cfg(feature = "clippy_x")]
fn f() {}
fn g() { let clippy_toml = 1; let _ = clippy_utils::x(); let _ = std::process::Command::new("cargo").arg("clippyd"); }
"##;
    assert!(
        source_findings(src, false).is_empty(),
        "{:?}",
        source_findings(src, false)
    );
}

#[test]
fn a_string_literal_that_names_the_word_is_found_in_every_form_and_every_file() {
    // The libp2p-swarm-derive shape: a string of an attribute that a macro parses into a type.
    let wrapped =
        "#[behaviour(to_swarm = \"Event<cfg_select! { clippy => A, _ => B }>\")]\nstruct S;";
    for (name, src) in [
        ("plain", "fn f() { let _ = \"not(clippy)\"; }"),
        ("raw", "fn f() { let _ = r#\"not(clippy)\"#; }"),
        ("byte", "fn f() { let _ = b\"not(clippy)\"; }"),
        ("C", "fn f() { let _ = c\"not(clippy)\"; }"),
        ("hex escape", "fn f() { let _ = \"not(\\x63lippy)\"; }"),
        (
            "unicode escape",
            "fn f() { let _ = \"not(\\u{63}lippy)\"; }",
        ),
        (
            "line continuation",
            "fn f() { let _ = \"not(cl\\\n        ippy)\"; }",
        ),
        (
            "concat",
            "fn f() { let _ = concat!(\"not(cl\", \"ippy)\"); }",
        ),
        ("attribute", wrapped),
        (
            "a derive helper",
            "#[derive(Foo)]\nstruct S { #[foo(ty = \"clippy\")] x: u8 }",
        ),
        ("a call argument", "fn f() { g(\"clippy\"); }"),
        ("whole literal", "const A: &str = \"clippy\";"),
    ] {
        for build_script in [false, true] {
            assert!(
                !source_findings(src, build_script).is_empty(),
                "{name} (build script: {build_script}): {src}"
            );
        }
    }
}

#[test]
fn a_string_literal_with_a_look_alike_word_is_not_found() {
    let src = r#"
fn f() {
    let _ = ["clippy_x", "myclippy", "clippyx", "CLIPPY", "cl", "ippy", "clippy2"];
}
"#;
    assert_eq!(source_findings(src, false), vec![]);
}

#[test]
fn a_reviewed_row_excuses_exactly_its_count_and_texts() {
    let src = "fn f() { let _ = (\"clippy\", \"clippy.toml\"); }\n";
    let row = exact_row("pigeon-x", "src/lib.rs", src);
    assert_eq!(row.count, 2);
    assert_eq!(
        string_row_problems(&[row], "pigeon-x", "src/lib.rs", src, false),
        Vec::<String>::new()
    );
    for wrong_count in [1, 3] {
        let table = [super::ReviewedStrings {
            count: wrong_count,
            ..row
        }];
        let problems = string_row_problems(&table, "pigeon-x", "src/lib.rs", src, false);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("2 string literals"), "{problems:?}");
        assert!(
            problems[0].contains(&format!("says {wrong_count}")),
            "{problems:?}"
        );
    }
}

#[test]
fn a_reviewed_literal_swapped_for_another_of_the_same_count_is_refused() {
    // The count alone would pass: two literals name the word in both versions.
    let reviewed = "fn f() { let _ = (\"clippy.toml\", \"a clippy message\"); }\n";
    let swapped =
        "fn f() { let _ = (\"clippy.toml\", \"[u8; if cfg!(clippy) { 4 } else { 8 }]\"); }\n";
    let row = exact_row("pigeon-x", "src/lib.rs", reviewed);
    assert_eq!(super::string_hits_of(swapped).0, row.count);
    assert_eq!(
        string_row_problems(&[row], "pigeon-x", "src/lib.rs", reviewed, false),
        Vec::<String>::new()
    );
    let problems = string_row_problems(&[row], "pigeon-x", "src/lib.rs", swapped, false);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("sha256"), "{problems:?}");
    // The same texts in another order are another file too: the digest follows the file order.
    let reordered = "fn f() { let _ = (\"a clippy message\", \"clippy.toml\"); }\n";
    assert_eq!(
        string_row_problems(&[row], "pigeon-x", "src/lib.rs", reordered, false).len(),
        1
    );
}

#[test]
fn the_digest_does_not_depend_on_where_the_texts_are_cut() {
    assert_ne!(
        super::atomstrings::digest(&["ab clippy", "c"]),
        super::atomstrings::digest(&["ab clippy c"])
    );
    assert_ne!(
        super::atomstrings::digest(&["clippy a", "b"]),
        super::atomstrings::digest(&["clippy ", "ab"])
    );
}

#[test]
fn a_row_does_not_excuse_another_file_or_another_crate() {
    let src = "fn f() { let _ = \"clippy\"; }\n";
    let row = exact_row("pigeon-x", "src/lib.rs", src);
    assert_eq!(
        string_row_problems(&[row], "pigeon-x", "src/other.rs", src, false).len(),
        1
    );
    assert_eq!(
        string_row_problems(&[row], "pigeon-y", "src/lib.rs", src, false).len(),
        1
    );
}

#[test]
fn a_row_for_a_file_without_a_hit_is_a_mismatch() {
    let row = exact_row("pigeon-x", "src/lib.rs", "fn f() { let _ = \"clippy\"; }\n");
    let problems = string_row_problems(&[row], "pigeon-x", "src/lib.rs", "fn f() {}\n", false);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("0 string literals"), "{problems:?}");
}

#[test]
fn a_row_never_excuses_a_build_script() {
    let src = "fn main() { println!(\"cargo:rustc-cfg=clippy\"); }\n";
    let row = exact_row("pigeon-x", "build.rs", src);
    let problems = string_row_problems(&[row], "pigeon-x", "build.rs", src, true);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("build script"), "{problems:?}");
}

#[test]
fn a_row_does_not_excuse_the_atom_itself() {
    let src = "#[cfg(not(clippy))]\nfn f() { let _ = \"clippy\"; }\n";
    let row = exact_row("pigeon-x", "src/lib.rs", src);
    let problems = string_row_problems(&[row], "pigeon-x", "src/lib.rs", src, false);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("identifier `clippy`"), "{problems:?}");
}

#[test]
fn a_row_is_recorded_as_used_only_when_its_file_is_scanned() {
    let src = "fn f() { let _ = \"clippy\"; }\n";
    let table = [exact_row("pigeon-x", "src/lib.rs", src)];
    let mut report = crate::report::Report::default();
    super::check_source(
        &table,
        "pigeon-x",
        "src/lib.rs",
        src,
        (false, false),
        &mut report,
    );
    assert_eq!(report.violations.len(), 0, "{:?}", report.violations);
    assert_eq!(
        super::atomstrings::stale_rows(&table, &report.approvals_used),
        Vec::<String>::new()
    );
    let untouched = crate::report::Report::default();
    assert_eq!(
        super::atomstrings::stale_rows(&table, &untouched.approvals_used),
        vec!["pigeon-x src/lib.rs".to_owned()]
    );
}

#[test]
fn two_rows_for_one_file_are_reported() {
    let src = "fn f() { let _ = \"clippy\"; }\n";
    let table = [
        exact_row("pigeon-x", "src/lib.rs", src),
        exact_row("pigeon-x", "src/lib.rs", src),
        exact_row("pigeon-x", "src/other.rs", src),
    ];
    assert_eq!(
        super::atomstrings::duplicate_rows(&table),
        vec!["pigeon-x src/lib.rs".to_owned()]
    );
}

#[test]
fn every_row_of_the_real_table_is_well_formed() {
    let table = super::REVIEWED_ATOM_STRINGS;
    assert!(table.len() > 50, "the table lost its rows");
    assert_eq!(
        super::atomstrings::duplicate_rows(table),
        Vec::<String>::new()
    );
    for row in table {
        assert!(row.count > 0, "{}: a row with no literal", row.path);
        assert!(
            row.sha256.len() == 64
                && row
                    .sha256
                    .chars()
                    .all(|k| k.is_ascii_hexdigit() && !k.is_ascii_uppercase()),
            "{}: the digest is 64 lowercase hex digits",
            row.path
        );
        assert!(
            row.reason.len() > 30,
            "{}: a reason that says nothing",
            row.path
        );
        assert!(
            !row.path.contains('\\'),
            "{}: a path with a backslash",
            row.path
        );
        assert!(
            std::path::Path::new(row.path)
                .extension()
                .is_some_and(|extension| extension == "rs"),
            "{}: a row names a Rust file",
            row.path
        );
    }
}

/// The row that matches `src` exactly (the digest is leaked: a test table holds `&'static str`).
fn exact_row(crate_name: &'static str, path: &'static str, src: &str) -> super::ReviewedStrings {
    let (count, sha256) = super::string_hits_of(src);
    super::ReviewedStrings {
        crate_name,
        path,
        count,
        sha256: Box::leak(sha256.into_boxed_str()),
        reason: "a test row",
    }
}

/// What `check_source` reports for one file judged against `table`.
fn string_row_problems(
    table: &[super::ReviewedStrings],
    crate_name: &str,
    path: &str,
    src: &str,
    build_script: bool,
) -> Vec<String> {
    let mut report = crate::report::Report::default();
    super::check_source(
        table,
        crate_name,
        path,
        src,
        (build_script, false),
        &mut report,
    );
    report
        .violations
        .into_iter()
        .map(|violation| violation.detail)
        .collect()
}

#[test]
fn empty_source_has_no_findings() {
    assert_eq!(source_findings("", true), vec![]);
}

#[test]
fn every_way_to_enable_a_feature_gate_is_found() {
    for (name, src) in [
        ("inner attribute", "#![feature(macro_attr)]\nfn main() {}"),
        (
            "rustc_private outside its row",
            "#![feature(rustc_private)]",
        ),
        ("macro_derive", "#![feature(macro_derive)]"),
        (
            "several gates",
            "#![feature(macro_attr, macro_derive, decl_macro)]",
        ),
        ("outer attribute", "#[feature(macro_attr)]\nfn f() {}"),
        ("cfg_attr", "#![cfg_attr(all(), feature(macro_attr))]"),
        (
            "cfg_attr, nested",
            "#![cfg_attr(test, cfg_attr(unix, feature(macro_attr)))]",
        ),
        (
            "cfg_attr, any predicate",
            "#![cfg_attr(not(feature = \"x\"), feature(macro_attr))]",
        ),
        ("raw identifier", "#![r#feature(macro_attr)]"),
        (
            "raw identifier in cfg_attr",
            "#![cfg_attr(all(), r#feature(macro_attr))]",
        ),
        ("spaced", "# ! [ feature ( macro_attr ) ]"),
        (
            "multi-line",
            "#![\n    feature(\n        macro_attr\n    )\n]",
        ),
        (
            "in a macro body",
            "macro_rules! m { () => { #![feature(macro_attr)] }; }",
        ),
        ("empty gate list", "#![feature()]"),
        (
            "one gate of the row and one outside it",
            "#![feature(rustc_private, macro_attr)]",
        ),
    ] {
        assert!(!source_findings(src, false).is_empty(), "{name}: {src}");
    }
}

#[test]
fn a_gate_is_allowed_only_in_the_file_that_has_its_row() {
    let src = "#![feature(rustc_private)]\nfn main() {}";
    let row = super::allowed_gates("tools/guards/keylint/driver/src/main.rs");
    assert_eq!(row, ["rustc_private"]);
    assert_eq!(source_findings_with_gates(src, false, row), vec![]);
    // The row names one gate: a second gate in the same file, or the gate in another file, is refused.
    assert_eq!(
        source_findings_with_gates("#![feature(rustc_private, macro_attr)]", false, row).len(),
        1
    );
    assert_eq!(
        source_findings_with_gates("#![feature(macro_attr)]", false, row).len(),
        1
    );
    assert_eq!(
        super::allowed_gates("crates/crypto/src/lib.rs"),
        <&[&str]>::default()
    );
    assert_eq!(super::allowed_gates("src/main.rs"), <&[&str]>::default());
}

#[test]
fn the_cargo_feature_predicate_and_other_names_are_not_gates() {
    let src = r#"
#[cfg(feature = "x")]
fn a() {}
#![cfg_attr(feature = "x", derive(Debug))]
#[cfg(all(feature = "a", not(feature = "b")))]
fn b() {}
fn feature(x: u8) -> u8 { x }
fn c() -> u8 { feature(1) }
const FEATURES: [&str; 1] = ["feature(macro_attr)"];
// #![feature(macro_attr)]
/// Never write `#![feature(macro_attr)]`.
/* #![feature(macro_attr)] */
fn d() { let v = vec![feature(2), feature(3)]; let _ = v; }
#[derive(Debug)]
struct S { feature: u8 }
"#;
    assert!(
        source_findings(src, false).is_empty(),
        "{:?}",
        source_findings(src, false)
    );
}

#[test]
fn the_gate_finding_names_the_gate_and_the_reason() {
    let found = source_findings("fn a() {}\n#![feature(macro_attr)]", false);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 2);
    assert!(
        found[0].detail.contains("[macro_attr]"),
        "{}",
        found[0].detail
    );
    assert!(
        found[0].detail.contains("ALLOWED_FEATURE_GATES"),
        "{}",
        found[0].detail
    );
}

#[test]
fn a_gate_row_whose_file_no_longer_enables_the_gate_is_stale() {
    let row = super::ALLOWED_FEATURE_GATES[0];
    // The file is there and names the gate: no problem. Without the guard tool no row is checked.
    let fine = tooling_root(
        "gate-fine",
        vec![package("tools/guards", "guards", "")],
        &[(row.0, "#![feature(rustc_private)]\n")],
    );
    let none = pin_problems(&fine);
    remove(&fine);
    let stale = |problems: &[String]| {
        problems
            .iter()
            .filter(|problem| problem.contains("a row of ALLOWED_FEATURE_GATES"))
            .count()
    };
    assert_eq!(stale(&none), 0, "{none:#?}");
    // The file is there without the gate.
    let without = tooling_root(
        "gate-without",
        vec![package("tools/guards", "guards", "")],
        &[(row.0, "fn main() {}\n")],
    );
    let problems = pin_problems(&without);
    remove(&without);
    assert_eq!(stale(&problems), 1, "{problems:#?}");
    // The file is gone.
    let gone = tooling_root(
        "gate-gone",
        vec![package("tools/guards", "guards", "")],
        &[],
    );
    let problems = pin_problems(&gone);
    remove(&gone);
    assert_eq!(stale(&problems), 1, "{problems:#?}");
}

#[test]
fn a_gate_row_is_matched_by_repository_path_in_the_tooling_scan_only() {
    // The same text under the row's path in a tooling package passes; as a member's file it is refused.
    let row = super::ALLOWED_FEATURE_GATES[0].0;
    let mut report = crate::report::Report::default();
    super::check_source(
        &[],
        "probe",
        row,
        "#![feature(rustc_private)]",
        (false, true),
        &mut report,
    );
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    super::check_source(
        &[],
        "probe",
        row,
        "#![feature(rustc_private)]",
        (false, false),
        &mut report,
    );
    assert_eq!(report.violations.len(), 1);
    super::check_source(
        &[],
        "probe",
        "src/main.rs",
        "#![feature(rustc_private)]",
        (false, true),
        &mut report,
    );
    assert_eq!(report.violations.len(), 2);
}

#[test]
fn a_backslash_in_any_basic_string_is_found_on_its_own_line() {
    // Keys, headers and values; single-line and multi-line; cargo decodes every one of them.
    for (name, text, line) in [
        (
            "value",
            "[build]\nrustflags = [\"-Zcrate\\u002dattr=feature(macro_attr)\"]\n",
            2,
        ),
        ("plain value", "description = \"tab\\there\"\n", 1),
        ("escaped quote", "description = \"a \\\"b\\\"\"\n", 1),
        (
            "multi-line, line-ending backslash",
            "[build]\nrustflags = [\"\"\"-Zcrate-\\\nattr=feature(macro_attr)\"\"\"]\n",
            2,
        ),
        (
            "later line of a multi-line string",
            "x = \"\"\"\nplain\n\\u0041\n\"\"\"\n",
            3,
        ),
        (
            "after a multi-line string",
            "x = \"\"\"\nplain\n\"\"\"\ny = \"\\n\"\n",
            4,
        ),
        ("array element", "list = [\n  \"a\",\n  \"b\\n\",\n]\n", 3),
        ("inline table key", "t = { \"k\\u0041\" = 1 }\n", 1),
    ] {
        let found = manifest_findings(text);
        assert_eq!(found.len(), 1, "{name}: {text}");
        assert_eq!(found[0].line, line, "{name}: {text}");
        assert!(
            found[0].detail.contains("escape sequence"),
            "{}",
            found[0].detail
        );
    }
    // A literal string decodes nothing, and a comment is not a string.
    let text = "a = 'c\\u006cippy'\nb = '''\n\\\n'''\n# \"x\\ty\"\nc = \"d\" # \"e\\f\"\n";
    assert_eq!(manifest_findings(text), vec![]);
}

#[test]
fn the_line_of_the_identifier_is_reported() {
    assert_eq!(
        lines("fn a() {}\n\n#[cfg(not(clippy))]\nfn b() {}\n", false),
        vec![3]
    );
}

#[test]
fn a_build_script_directive_that_names_the_atom_is_found() {
    for (name, src) in [
        (
            "cargo: rustc-cfg",
            "fn main() { println!(\"cargo:rustc-cfg=clippy\"); }",
        ),
        (
            "cargo:: rustc-cfg",
            "fn main() { println!(\"cargo::rustc-cfg=clippy\"); }",
        ),
        (
            "cargo: rustc-check-cfg",
            "fn main() { println!(\"cargo:rustc-check-cfg=cfg(clippy)\"); }",
        ),
        (
            "cargo:: rustc-check-cfg",
            "fn main() { println!(\"cargo::rustc-check-cfg=cfg(clippy)\"); }",
        ),
        (
            "raw string",
            "fn main() { println!(r#\"cargo:rustc-cfg=clippy\"#); }",
        ),
        (
            "byte string",
            "fn main() { out.write_all(b\"cargo:rustc-cfg=clippy\\n\").unwrap(); }",
        ),
        (
            "C string",
            "fn main() { let _ = c\"cargo:rustc-cfg=clippy\"; }",
        ),
        (
            "hex escape",
            "fn main() { println!(\"cargo:rustc-cfg=\\x63lippy\"); }",
        ),
        (
            "unicode escape",
            "fn main() { println!(\"cargo:rustc-cfg=\\u{63}lippy\"); }",
        ),
        (
            "line continuation",
            "fn main() { println!(\"cargo:rustc-cfg=cl\\\n        ippy\"); }",
        ),
        (
            "concat",
            "fn main() { println!(\"{}\", concat!(\"cargo:rustc-cfg=cl\", \"ippy\")); }",
        ),
        (
            "bare ident through stringify",
            "fn main() { println!(\"cargo:rustc-cfg={}\", stringify!(clippy)); }",
        ),
    ] {
        assert!(!source_findings(src, true).is_empty(), "{name}: {src}");
    }
}

#[test]
fn a_build_script_string_is_reported_with_the_directive_message() {
    let src = "fn f() { println!(\"cargo:rustc-cfg=clippy\"); }";
    let in_build_script = source_findings(src, true);
    let elsewhere = source_findings(src, false);
    assert_eq!(in_build_script.len(), 1);
    assert_eq!(elsewhere.len(), 1);
    assert!(in_build_script[0].detail.contains("build script"));
    assert!(elsewhere[0].detail.contains("procedural macro"));
}

#[test]
fn build_script_strings_that_only_look_alike_pass() {
    let src = r#"
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo::rustc-cfg=has_x");
    println!("cargo:rustc-env=CLIPPY_ARGS=1");
    let _ = ["clippy_x", "myclippy", "clippyx", "CLIPPY", "cl", "ippy"];
}
"#;
    assert!(
        source_findings(src, true).is_empty(),
        "{:?}",
        source_findings(src, true)
    );
}

#[test]
fn a_manifest_cfg_that_names_the_atom_is_found() {
    for (name, text) in [
        (
            "target table",
            "[target.'cfg(clippy)'.dependencies]\nx = \"1\"\n",
        ),
        (
            "negated",
            "[target.'cfg(not(clippy))'.dependencies]\nx = \"1\"\n",
        ),
        (
            "nested",
            "[target.'cfg(any(unix, all(test, not(clippy))))'.dependencies]\n",
        ),
        ("spaced", "[target.'cfg ( clippy )'.dependencies]\n"),
        (
            "check-cfg",
            "[lints.rust]\nunexpected_cfgs = { level = \"warn\", check-cfg = ['cfg(clippy)'] }\n",
        ),
        ("multi-line", "check-cfg = [\n  'cfg(\n  clippy\n)',\n]\n"),
        ("escape", "[target.\"cfg(\\u0063lippy)\".dependencies]\n"),
        // The name is spelled by escapes outside the group, so no `cfg(` and no `clippy` is text.
        (
            "escaped header",
            "[target.\"cf\\u0067(c\\u006cippy)\".dependencies]\n",
        ),
        (
            "escaped dotted key",
            "target.\"cf\\u0067(c\\u006cippy)\".rustflags = []\n",
        ),
        (
            "escaped key of an inline table",
            "unexpected_cfgs = { \"c\\u006cippy\" = 1 }\n",
        ),
        (
            "escaped part of a dotted header",
            "[\"target\\u0020x\".'cfg(unix)']\n",
        ),
        (
            "escaped value of check-cfg",
            "check-cfg = [\"cfg(c\\u006cippy)\"]\n",
        ),
        (
            "config file",
            "[target.'cfg(not(clippy))']\nrustflags = []\n",
        ),
    ] {
        assert_eq!(manifest_findings(text).len(), 1, "{name}: {text}");
    }
}

#[test]
fn manifest_text_that_only_looks_alike_passes() {
    let text = "# \"c\\u006cippy\" in a comment\n\"plain key\" = \"tab here\"\nname = 'c\\u006cippy'\ndescription = 'a \\\"literal\\\" word with \\n in it'\nmulti = '''\nc\\u006cippy\n'''\n# cfg(clippy) in a comment\n[target.'cfg(unix)'.dependencies]\nlibc = \"1\"\n[lints.clippy]\npedantic = \"warn\"\nclippy-utils = \"1\"\n[target.'cfg(target_os = \"linux\")'.dependencies]\n";
    assert!(
        manifest_findings(text).is_empty(),
        "{:?}",
        manifest_findings(text)
    );
    assert_eq!(manifest_findings(""), vec![]);
}

#[test]
fn the_line_of_a_manifest_cfg_is_reported() {
    let found = manifest_findings("[package]\nname = \"x\"\n[target.'cfg(clippy)'.dependencies]\n");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 3);
}

fn row(path: &'static str, sha256: &'static str) -> scripts::ReviewedScript {
    scripts::ReviewedScript {
        path,
        sha256,
        reason: "test",
    }
}

fn found(rows: &[(&str, &str)]) -> BTreeMap<String, String> {
    rows.iter()
        .map(|(path, digest)| ((*path).to_owned(), (*digest).to_owned()))
        .collect()
}

#[test]
fn sha256_of_abc_is_the_known_vector() {
    assert_eq!(
        scripts::hex_digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn a_build_script_is_pinned_by_its_row() {
    let table = [row("a/build.rs", "aa")];
    assert_eq!(
        scripts::problems(&table, &found(&[("a/build.rs", "aa")])),
        Vec::<String>::new()
    );
    let changed = scripts::problems(&table, &found(&[("a/build.rs", "bb")]));
    assert_eq!(changed.len(), 1);
    assert!(changed[0].contains("sha256 is bb"), "{changed:?}");
    let unlisted = scripts::problems(
        &table,
        &found(&[("a/build.rs", "aa"), ("b/build.rs", "cc")]),
    );
    assert_eq!(unlisted.len(), 1);
    assert!(unlisted[0].starts_with("b/build.rs: build script without a reviewed row"));
    let stale = scripts::problems(&table, &found(&[]));
    assert_eq!(stale.len(), 1);
    assert!(stale[0].contains("no longer has"), "{stale:?}");
}

#[test]
fn the_reviewed_rows_hold_a_digest_and_a_reason() {
    for row in scripts::REVIEWED_BUILD_SCRIPTS {
        assert_eq!(row.sha256.len(), 64, "{}", row.path);
        assert!(
            row.sha256
                .chars()
                .all(|k| k.is_ascii_hexdigit() && !k.is_ascii_uppercase())
        );
        assert!(row.reason.len() > 20, "{}", row.path);
    }
}

/// A scratch repository root with `files` written under it; removed by the caller.
fn scratch_root(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("td-ps845-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (path, text) in files {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a file has a parent")).expect("create");
        std::fs::write(&file, text).expect("write");
    }
    crate::git_tree::init_and_add(&root);
    root
}

fn pin_problems(root: &std::path::Path) -> Vec<String> {
    pin_problems_with_locks(root, &[])
}

/// The problems of a scratch tree judged against `locks` instead of the table of the repository.
fn pin_problems_with_locks(root: &std::path::Path, locks: &[super::ReviewedLock]) -> Vec<String> {
    let mut report = crate::report::Report::default();
    let tracked = crate::tracked::Tracked::list(root).expect("the scratch tree is a repository");
    super::tooling::check_with(root, &[], &tracked, &mut report, locks, &[])
        .expect("the scratch tree can be read");
    report
        .violations
        .into_iter()
        .map(|violation| violation.detail)
        .collect()
}

/// The files of a package of the scratch tree: a manifest (`extra` lines follow `[package]`) and an
/// empty library root.
fn package(directory: &str, name: &str, extra: &str) -> Vec<(String, String)> {
    vec![
        (
            format!("{directory}/Cargo.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n{extra}\n"
            ),
        ),
        (
            format!("{directory}/src/lib.rs"),
            "pub fn f() {}\n".to_owned(),
        ),
    ]
}

/// A scratch repository with `packages` and the four exempt fixture trees of the real repository.
fn tooling_root(
    name: &str,
    packages: Vec<Vec<(String, String)>>,
    extra: &[(&str, &str)],
) -> std::path::PathBuf {
    let mut files: Vec<(String, String)> = packages.into_iter().flatten().collect();
    for tree in super::EXEMPT_FIXTURE_TREES {
        files.push((format!("{tree}/placeholder.txt"), String::new()));
    }
    files.extend(
        extra
            .iter()
            .map(|(path, text)| ((*path).to_owned(), (*text).to_owned())),
    );
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    scratch_root(name, &borrowed)
}

fn remove(root: &std::path::Path) {
    std::fs::remove_dir_all(root).expect("remove the scratch tree");
}

#[test]
fn in_the_repository_every_build_script_needs_its_reviewed_digest() {
    let root = tooling_root(
        "pins",
        vec![
            package("tools/guards", "guards", ""),
            package("tools/guards/keylint/driver", "driver", ""),
            // A build script named by a quoted key, and one found by its default name.
            package("tools/other", "other", "\"build\" = \"gen.rs\""),
            package("tools/third", "third", ""),
        ],
        &[
            ("tools/guards/keylint/driver/build.rs", "fn main() {}\n"),
            // The one reviewed row of the feature-gate allowlist, so it is not stale.
            (
                "tools/guards/keylint/driver/src/main.rs",
                "#![feature(rustc_private)]\nfn main() {}\n",
            ),
            ("tools/other/gen.rs", "fn main() {}\n"),
            ("tools/third/build.rs", "fn main() {}\n"),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    for needle in [
        "tools/guards/keylint/driver/build.rs: sha256 is",
        "tools/other/gen.rs: build script without a reviewed row",
        "tools/third/build.rs: build script without a reviewed row",
        "crates/proto/build.rs: a reviewed row names a build script the workspace no longer has",
    ] {
        assert!(
            problems.iter().any(|problem| problem.starts_with(needle)),
            "{needle}\n{problems:#?}"
        );
    }
    assert_eq!(problems.len(), 4, "{problems:#?}");
}

/// The findings about `Cargo.lock` files only: the scratch tree is a guard-bearing repository, so the
/// rows of the real repository (build scripts, feature gates) are reported stale next to them.
fn lock_problems(root: &std::path::Path, locks: &[super::ReviewedLock]) -> Vec<String> {
    pin_problems_with_locks(root, locks)
        .into_iter()
        .filter(|problem| problem.contains("Cargo.lock"))
        .collect()
}

fn lock_row(
    path: &'static str,
    text: &str,
    macro_crates: &'static [&'static str],
) -> super::ReviewedLock {
    super::ReviewedLock {
        path,
        sha256: Box::leak(scripts::hex_digest(text.as_bytes()).into_boxed_str()),
        macro_crates,
        reason: "test",
    }
}

const SERDE_LOCK: &str =
    "version = 4\n\n[[package]]\nname = \"serde_derive\"\nversion = \"1.0.229\"\n";

#[test]
fn a_tooling_lock_that_matches_its_row_passes() {
    let root = tooling_root(
        "lock-pass",
        vec![package("tools/guards", "guards", "")],
        &[("tools/guards/Cargo.lock", SERDE_LOCK)],
    );
    let rows = [lock_row(
        "tools/guards/Cargo.lock",
        SERDE_LOCK,
        &["serde_derive"],
    )];
    let problems = lock_problems(&root, &rows);
    remove(&root);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_tooling_lock_that_gains_a_dependency_edge_fails_until_its_row_is_reviewed() {
    let rows = [lock_row(
        "tools/guards/Cargo.lock",
        SERDE_LOCK,
        &["serde_derive"],
    )];
    let grown = format!("{SERDE_LOCK}dependencies = [\n \"syn\",\n]\n");
    let root = tooling_root(
        "lock-edge",
        vec![package("tools/guards", "guards", "")],
        &[("tools/guards/Cargo.lock", grown.as_str())],
    );
    let problems = lock_problems(&root, &rows);
    remove(&root);
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(
        problems[0].starts_with("tools/guards/Cargo.lock: sha256 is"),
        "{problems:#?}"
    );
}

#[test]
fn a_new_tooling_lock_without_a_row_fails() {
    let root = tooling_root(
        "lock-unlisted",
        vec![
            package("tools/guards", "guards", ""),
            package("tools/new", "new", ""),
        ],
        &[
            ("tools/guards/Cargo.lock", SERDE_LOCK),
            ("tools/new/Cargo.lock", SERDE_LOCK),
        ],
    );
    let rows = [lock_row(
        "tools/guards/Cargo.lock",
        SERDE_LOCK,
        &["serde_derive"],
    )];
    let problems = lock_problems(&root, &rows);
    remove(&root);
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(
        problems[0].starts_with("tools/new/Cargo.lock: tooling lock without a reviewed row"),
        "{problems:#?}"
    );
}

#[test]
fn a_row_for_a_tooling_lock_that_is_gone_is_stale() {
    let root = tooling_root(
        "lock-stale",
        vec![package("tools/guards", "guards", "")],
        &[("tools/guards/Cargo.lock", SERDE_LOCK)],
    );
    let rows = [
        lock_row("tools/guards/Cargo.lock", SERDE_LOCK, &["serde_derive"]),
        lock_row("tools/gone/Cargo.lock", SERDE_LOCK, &[]),
    ];
    let problems = lock_problems(&root, &rows);
    remove(&root);
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(
        problems[0].starts_with("tools/gone/Cargo.lock: a reviewed row names a tooling lock"),
        "{problems:#?}"
    );
}

#[test]
fn a_joiner_or_a_discriminator_in_a_tooling_lock_fails_even_with_a_matching_row() {
    for name in ["paste", "pastey", "rustversion"] {
        let text = format!("{SERDE_LOCK}\n[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n");
        let root = tooling_root(
            "lock-joiner",
            vec![package("tools/guards", "guards", "")],
            &[("tools/guards/Cargo.lock", text.as_str())],
        );
        let rows = [lock_row(
            "tools/guards/Cargo.lock",
            &text,
            &["serde_derive"],
        )];
        let problems = lock_problems(&root, &rows);
        remove(&root);
        assert_eq!(problems.len(), 1, "{name}: {problems:#?}");
        assert!(
            problems[0].contains(&format!("the lock holds `{name}`")),
            "{problems:#?}"
        );
    }
}

#[test]
fn the_lock_rows_name_their_macro_crates_and_those_are_in_the_real_lock() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for row in super::REVIEWED_TOOLING_LOCKS {
        assert_eq!(row.sha256.len(), 64, "{}", row.path);
        assert!(row.reason.contains("no joiner") && row.reason.contains("no discriminator"));
        let text = std::fs::read_to_string(root.join(row.path)).expect("the locked file exists");
        for name in row.macro_crates {
            assert!(row.reason.contains(name), "{}: {name}", row.path);
            assert!(
                text.contains(&format!("name = \"{name}\"")),
                "{}: {name}",
                row.path
            );
        }
        assert!(
            super::locks::forbidden_packages(&text).is_empty(),
            "{}",
            row.path
        );
    }
}

#[test]
fn without_the_guard_tool_no_digest_is_asked_for() {
    let root = tooling_root(
        "nopins",
        vec![package("tools/third", "third", "")],
        &[("tools/third/build.rs", "fn main() {}\n")],
    );
    let problems = pin_problems(&root);
    remove(&root);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn an_exempt_row_whose_directory_is_gone_is_stale() {
    let root = scratch_root(
        "stale",
        &[
            (
                "tools/guards/Cargo.toml",
                "[package]\nname = \"guards\"\nversion = \"0.0.0\"\n",
            ),
            ("tools/guards/src/lib.rs", "pub fn f() {}\n"),
            ("tools/flows/fixtures/placeholder.txt", ""),
            ("tools/guards/fixtures/placeholder.txt", ""),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let stale: Vec<_> = problems
        .iter()
        .filter(|problem| problem.contains("an exempt fixture tree of EXEMPT_FIXTURE_TREES"))
        .collect();
    assert_eq!(stale.len(), 2, "{problems:#?}");
    assert!(
        stale[0].starts_with("tools/guards/keylint/fixtures:"),
        "{stale:?}"
    );
    assert!(
        stale[1].starts_with("tools/guards/src/clippybans/fixtures:"),
        "{stale:?}"
    );
}

#[test]
fn a_symbolic_link_is_a_finding_only_when_it_leads_to_rust_or_a_manifest() {
    let root = tooling_root(
        "links",
        vec![package("tools/real", "real", "")],
        &[("tools/python/tool.py", "print(1)\n")],
    );
    std::os::unix::fs::symlink(root.join("tools/real/src"), root.join("tools/rust_link"))
        .expect("link");
    std::os::unix::fs::symlink(root.join("tools/python"), root.join("tools/python_link"))
        .expect("link");
    std::os::unix::fs::symlink(root.join("tools/nowhere"), root.join("tools/dangling"))
        .expect("link");
    let problems = pin_problems(&root);
    remove(&root);
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(
        problems[0].starts_with("tools/rust_link: symbolic link to Rust code"),
        "{problems:#?}"
    );
}

#[test]
fn a_tracked_file_in_a_target_directory_is_read_wherever_the_directory_lies() {
    let atom = "#[cfg(clippy)]\npub fn x() {}\n";
    let root = tooling_root(
        "target",
        vec![package(
            "tools/t",
            "t",
            "\n[[bin]]\nname = \"declared\"\npath = \"target/declared.rs\"",
        )],
        &[
            // Reached by `#[path]`, as a declared target, and by `mod target;` below `src`.
            ("tools/t/target/reached.rs", atom),
            ("tools/t/target/declared.rs", atom),
            ("tools/t/src/target/mod.rs", atom),
            // No name is skipped: a tracked file that nothing reaches is read (build output is
            // untracked, so it is not in the set).
            ("tools/t/target/loose.rs", atom),
            ("tools/t/src/deep/target/orphan.rs", atom),
            (
                "tools/t/src/lib.rs",
                "#[path = \"../target/reached.rs\"]\npub mod reached;\npub mod target;\n",
            ),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let named = |file: &str| problems.iter().any(|problem| problem.starts_with(file));
    assert!(named("tools/t/target/reached.rs:1:"), "{problems:#?}");
    assert!(named("tools/t/target/declared.rs:1:"), "{problems:#?}");
    assert!(named("tools/t/src/target/mod.rs:1:"), "{problems:#?}");
    assert!(
        named("tools/t/src/deep/target/orphan.rs:1:"),
        "{problems:#?}"
    );
    assert!(named("tools/t/target/loose.rs:1:"), "{problems:#?}");
    assert_eq!(problems.len(), 5, "{problems:#?}");
}

/// A planted Rust file whose line 5 is a `cfg` that names the atom.
fn planted_atom_file() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/bad-sources/crates/sdk/src/orphan.rs.planted"
    ))
    .expect("the planted file is in the fixtures")
}

#[test]
fn a_tracked_rust_file_under_tools_that_no_package_holds_is_read() {
    let planted = planted_atom_file();
    let root = tooling_root(
        "loose",
        vec![
            package("tools/t", "t", ""),
            package("tools/t/inner/m", "m", ""),
        ],
        &[
            // Beside no manifest at all, and below a manifest that has no package (a virtual
            // workspace nested in a package: the scan of the package leaves its files out).
            ("tools/loose/x.rs", &planted),
            (
                "tools/t/inner/Cargo.toml",
                "[workspace]\nmembers = [\"m\"]\nresolver = \"3\"\n",
            ),
            ("tools/t/inner/y.rs", &planted),
            // Held by the package: read once, by its own scan.
            ("tools/t/src/held.rs", &planted),
            // In an exempt tree: not read.
            ("tools/guards/fixtures/z.rs", &planted),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let named = |file: &str| {
        problems
            .iter()
            .filter(|problem| problem.starts_with(file))
            .count()
    };
    assert_eq!(named("tools/loose/x.rs:5:"), 1, "{problems:#?}");
    assert_eq!(named("tools/t/inner/y.rs:5:"), 1, "{problems:#?}");
    assert_eq!(named("tools/t/src/held.rs:5:"), 1, "{problems:#?}");
    assert_eq!(problems.len(), 3, "{problems:#?}");
}

#[test]
fn a_tracked_link_under_tools_is_reported_unless_it_lies_in_an_exempt_tree() {
    let root = tooling_root(
        "links",
        vec![package("tools/t", "t", "")],
        &[("tools/other/data.txt", "data\n")],
    );
    for link in ["tools/other/data.link", "tools/guards/fixtures/data.link"] {
        std::os::unix::fs::symlink("../../../tools/other/data.txt", root.join(link))
            .expect("plant a link");
    }
    crate::git_tree::init_and_add(&root);
    // The gitlink names no directory on disk, so it is added after the last `git add --all`; one
    // lies in the exempt tree as well.
    for gitlink in ["tools/vendored", "tools/guards/fixtures/vendored"] {
        crate::git_tree::git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,0123456789abcdef0123456789abcdef01234567,{gitlink}"),
            ],
        );
    }
    let problems = pin_problems(&root);
    remove(&root);
    assert_eq!(
        problems,
        [
            "tools/other/data.link: a tracked symbolic link (the guard does not follow links)",
            "tools/vendored: a tracked gitlink (the guard cannot see files of another repository)",
        ],
        "{problems:#?}"
    );
}

#[test]
fn a_directory_named_fixtures_that_is_not_exempt_is_scanned_and_its_finding_reported() {
    let atom = "#[cfg(clippy)]\npub fn x() {}\n";
    let root = tooling_root(
        "fixtures-by-name",
        vec![package("tools/t", "t", "")],
        &[
            // Reached by no `mod` declaration, so only the directory walk can find them: below `src`
            // and at the crate root, neither of them an exempt tree.
            ("tools/t/src/fixtures/loose.rs", atom),
            ("tools/t/fixtures/loose.rs", atom),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let named = |file: &str| problems.iter().any(|problem| problem.starts_with(file));
    assert!(named("tools/t/src/fixtures/loose.rs:1:"), "{problems:#?}");
    assert!(named("tools/t/fixtures/loose.rs:1:"), "{problems:#?}");
    assert_eq!(problems.len(), 2, "{problems:#?}");
}

#[test]
fn a_cargo_config_in_an_exempt_tree_is_not_a_finding_and_the_same_tree_not_exempt_is() {
    let root = tooling_root(
        "exempt-config",
        vec![package("tools/t", "t", "")],
        &[("tools/guards/fixtures/planted/.cargo/config.toml", "")],
    );
    let planted = root.join("tools/guards/fixtures/planted");
    let findings = |exempt: &[std::path::PathBuf]| {
        let mut report = crate::report::Report::default();
        super::cargoconfig::check(&root, exempt, &mut report)
            .expect("the scratch tree can be read");
        report
            .violations
            .into_iter()
            .map(|violation| violation.detail)
            .collect::<Vec<_>>()
    };
    let exempt = findings(&[crate::tracked::resolve(&planted)]);
    let not_exempt = findings(&[]);
    remove(&root);
    assert!(exempt.is_empty(), "{exempt:#?}");
    assert_eq!(not_exempt.len(), 1, "{not_exempt:#?}");
    assert!(
        not_exempt[0].starts_with(
            "tools/guards/fixtures/planted/.cargo/config.toml: an entry of a `.cargo` directory below the repository root: no cargo config file may exist there"
        ),
        "{not_exempt:#?}"
    );
}

#[test]
fn a_package_that_lies_in_an_exempt_tree_is_refused_and_not_scanned() {
    let root = tooling_root(
        "member",
        vec![package(
            "tools/guards/fixtures/planted",
            "planted",
            "workspace = \"../../../host\"",
        )],
        &[
            (
                "tools/guards/fixtures/planted/src/lib.rs",
                "#[cfg(clippy)]\npub fn x() {}\n",
            ),
            (
                "tools/host/Cargo.toml",
                "[package]\nname = \"host\"\nversion = \"0.0.0\"\nedition = \"2024\"\n[workspace]\nmembers = [\"../guards/fixtures/planted\"]\n",
            ),
            ("tools/host/src/lib.rs", "pub fn f() {}\n"),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(
        problems[0].starts_with("tools/guards/fixtures/planted: a package of a tooling workspace lies in an exempt fixture tree"),
        "{problems:#?}"
    );
}

/// The problems of the cargo config walk that name the file `path` (a prefix of the problem text).
fn config_problems(problems: &[String]) -> Vec<&str> {
    problems
        .iter()
        .filter(|problem| {
            problem.contains("an entry of a `.cargo` directory below the repository root")
        })
        .map(|problem| problem.split(':').next().unwrap_or_default())
        .collect()
}

#[test]
fn a_cargo_config_is_found_wherever_it_lies() {
    // No `.git` directory: the walk reads the file system, so a path that git does not track is a
    // finding as well, and no path is excused by a row.
    let root = tooling_root(
        "configs",
        vec![package("tools/t", "t", "")],
        &[
            // The repository root, a member, a tooling crate, the older file name, a tree that no
            // other rule walks, and a `.cargo` below a directory named `target` that is not a crate root.
            (".cargo/config.toml", "[alias]\nclippy = \"check\"\n"),
            ("crates/member/.cargo/config.toml", ""),
            ("tools/t/.cargo/config.toml", ""),
            ("tools/legacy/.cargo/config", ""),
            ("docs/deep/er/.cargo/config.toml", ""),
            ("tools/t/src/target/.cargo/config.toml", ""),
            // The spike workspace that the closed list of an earlier rule excused, and trees that git
            // ignores in a checkout of the repository.
            ("spikes/s1/.cargo/config.toml", ""),
            ("spikes/s1/.cargo/config", ""),
            ("internal/x/.cargo/config.toml", ""),
            ("node_modules/x/.cargo/config.toml", ""),
            // A `.git` that is not at the root is not skipped.
            ("x/.git/.cargo/config.toml", ""),
            // Any other name in `.cargo` is refused too, and a config name outside `.cargo` is not.
            ("tools/t/.cargo/extra.toml", ""),
            ("tools/t/config.toml", ""),
            // Not read: the exempt trees, `.git` at the root and `target` at a crate root.
            ("tools/guards/fixtures/planted/.cargo/config.toml", ""),
            (".git/.cargo/config.toml", ""),
            ("tools/t/target/.cargo/config.toml", ""),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let mut found = config_problems(&problems);
    found.sort_unstable();
    assert_eq!(
        found,
        vec![
            ".cargo/config.toml",
            "crates/member/.cargo/config.toml",
            "docs/deep/er/.cargo/config.toml",
            "internal/x/.cargo/config.toml",
            "node_modules/x/.cargo/config.toml",
            "spikes/s1/.cargo/config",
            "spikes/s1/.cargo/config.toml",
            "tools/legacy/.cargo/config",
            "tools/t/.cargo/config.toml",
            "tools/t/.cargo/extra.toml",
            "tools/t/src/target/.cargo/config.toml",
            "x/.git/.cargo/config.toml",
        ],
        "{problems:#?}"
    );
}

#[test]
fn a_cargo_config_in_another_case_is_found() {
    // A checkout that folds names (macOS, Windows) loads each of these as `.cargo/config.toml`; the
    // Linux cargo would not. Every entry of a `.cargo` directory is refused whatever its name, so the
    // full case fold of a ligature (U+FB01 opens as `fi` on APFS) is found; the directory name is
    // compared without its non-ASCII characters (HFS+ ignores U+200C).
    let root = tooling_root(
        "config-cases",
        vec![package("tools/t", "t", "")],
        &[
            (".CARGO/config.toml", ""),
            ("a/.cargo/Config.toml", ""),
            ("b/.Cargo/CONFIG", ""),
            ("c/.cargo/config.TOML", ""),
            ("d/.CARGO/extra.toml", ""),
            ("f/.cargo/con\u{FB01}g.toml", ""),
            ("g/.cargo/con\u{FB01}g", ""),
            ("h/.car\u{200C}go/config.toml", ""),
            // A directory entry is one finding, and is not walked.
            ("i/.cargo/dir/inner.txt", ""),
            // Not a `.cargo` directory, whatever its entries are called.
            ("e/.cargos/Config.toml", ""),
            ("j/cargo/config.toml", ""),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let mut found = config_problems(&problems);
    found.sort_unstable();
    assert_eq!(
        found,
        vec![
            ".CARGO/config.toml",
            "a/.cargo/Config.toml",
            "b/.Cargo/CONFIG",
            "c/.cargo/config.TOML",
            "d/.CARGO/extra.toml",
            "f/.cargo/con\u{FB01}g.toml",
            "g/.cargo/con\u{FB01}g",
            "h/.car\u{200C}go/config.toml",
            "i/.cargo/dir",
        ],
        "{problems:#?}"
    );
}

#[test]
fn a_planted_cargo_config_with_the_atom_fires_where_the_guard_tool_is() {
    let atom_config = "[target.'cfg(clippy)']\nrustflags = [\"--cfg\", \"x\"]\n";
    let root = tooling_root(
        "planted-config",
        // The guard tool is present, so the walk runs as it does on the repository.
        vec![package("tools/guards", "guards", "")],
        &[
            ("spikes/s1/.cargo/config.toml", atom_config),
            ("tools/t/.cargo/config.toml", atom_config),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let at = |path: &str| -> Vec<&String> {
        problems
            .iter()
            .filter(|problem| problem.starts_with(&format!("{path}:")))
            .collect()
    };
    // Outside `tools/`, only the cargo config walk reads the file: exactly one finding.
    let spike = at("spikes/s1/.cargo/config.toml");
    assert_eq!(spike.len(), 1, "{problems:#?}");
    assert!(
        spike[0].contains("an entry of a `.cargo` directory below the repository root"),
        "{problems:#?}"
    );
    // Inside `tools/`, the manifest walk reads it too: the cargo config finding and the atom.
    let tool = at("tools/t/.cargo/config.toml");
    assert_eq!(tool.len(), 2, "{problems:#?}");
    assert!(
        tool.iter().any(|problem| problem
            .contains("an entry of a `.cargo` directory below the repository root")),
        "{problems:#?}"
    );
    assert!(
        tool.iter()
            .any(|problem| problem.contains("a `cfg(…)` expression")),
        "{problems:#?}"
    );
}

#[test]
fn a_cargo_directory_or_config_that_is_a_symbolic_link_is_found() {
    let root = tooling_root(
        "config-links",
        vec![package("tools/t", "t", "")],
        &[("tools/target_file.toml", "")],
    );
    // Empty `.cargo` directories: no entry, so no finding of their own.
    for directory in ["tools/real/.cargo", "tools/other/.cargo"] {
        std::fs::create_dir_all(root.join(directory)).expect("create");
    }
    // A directory named `.cargo` that is a link, and a config that is a link inside a real `.cargo`.
    std::os::unix::fs::symlink(root.join("tools/real/.cargo"), root.join("tools/t/.cargo"))
        .expect("link");
    for link in ["config.toml", "other.toml"] {
        std::os::unix::fs::symlink(
            root.join("tools/target_file.toml"),
            root.join("tools/other/.cargo").join(link),
        )
        .expect("link");
    }
    let problems = pin_problems(&root);
    remove(&root);
    let mut linked: Vec<&str> = problems
        .iter()
        .filter(|problem| problem.contains("a symbolic link that cargo would follow"))
        .map(|problem| problem.split(':').next().unwrap_or_default())
        .collect();
    linked.sort_unstable();
    assert_eq!(
        linked,
        vec![
            "tools/other/.cargo/config.toml",
            "tools/other/.cargo/other.toml",
            "tools/t/.cargo",
        ],
        "{problems:#?}"
    );
    assert!(config_problems(&problems).is_empty(), "{problems:#?}");
}
