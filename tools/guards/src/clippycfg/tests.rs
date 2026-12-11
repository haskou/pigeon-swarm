// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the clippy-cfg rule: one planted case per form of the escape, a corpus that must
//! pass, and the kept rules (manifests, build-script and lock rows, exempt trees, cargo config).
//! The same rule over whole fixture workspaces is in `tests/clippy_cfg.rs`.

use super::{manifest_findings, scripts, source_findings};
use std::collections::BTreeMap;

fn lines(src: &str) -> Vec<usize> {
    source_findings(src)
        .iter()
        .map(|finding| finding.line)
        .collect()
}

/// Every form of the atom in an attribute or a cfg macro, as `(name, source)`.
const ATOM_FORMS: &[(&str, &str)] = &[
    ("cfg", "#[cfg(clippy)]\nfn f() {}"),
    ("cfg not", "#[cfg(not(clippy))]\nfn f() {}"),
    (
        "cfg nested",
        "#[cfg(any(unix, all(not(clippy), test)))]\nfn f() {}",
    ),
    ("inner cfg", "#![cfg(clippy)]"),
    ("inner cfg not", "#![cfg(not(clippy))]"),
    ("cfg_attr", "#[cfg_attr(clippy, derive(Debug))]\nstruct S;"),
    (
        "cfg_attr not",
        "#[cfg_attr(not(clippy), allow(dead_code))]\nfn f() {}",
    ),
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
        "cfg_select path",
        "std::cfg_select! { clippy => { fn f() {} } _ => { fn f() {} } }",
    ),
    (
        "cfg_if",
        "cfg_if::cfg_if! { if #[cfg(clippy)] { fn f() {} } else { fn f() {} } }",
    ),
    (
        "cfg_if without attribute",
        "cfg_if! { if clippy { fn f() {} } }",
    ),
];

#[test]
fn every_cfg_form_that_names_the_atom_is_found() {
    for (name, src) in ATOM_FORMS {
        assert_eq!(source_findings(src).len(), 1, "{name}: {src}");
    }
}

#[test]
fn the_line_of_the_identifier_is_reported() {
    assert_eq!(
        lines("fn a() {}\n\n#[cfg(not(clippy))]\nfn b() {}\n"),
        vec![3]
    );
    assert_eq!(
        lines("#[cfg(\n    not(\n        clippy\n    )\n)]\n"),
        vec![3]
    );
}

#[test]
fn the_finding_names_the_atom_and_the_reason() {
    let found = source_findings("#[cfg(clippy)]\nfn f() {}");
    assert!(
        found[0]
            .detail
            .contains("the cfg atom that only a clippy run sets"),
        "{}",
        found[0].detail
    );
}

#[test]
fn lint_paths_tool_paths_and_look_alikes_pass() {
    let src = r##"
#![allow(clippy::all, clippy::pedantic)]
#![cfg_attr(test, allow(clippy::unwrap_used, reason = "tests"))]
#[allow(clippy::x)]
#[expect(clippy::x, reason = "..")]
#[warn(::clippy::style)]
#[deny(clippy :: needless_return)]
#[clippy::msrv = "1.0"]
#![clippy::cognitive_complexity = "30"]
fn f() {}
// #[cfg(clippy)] in a line comment
/// Never write `#[cfg(not(clippy))]` here (doc comment).
/* #![cfg(clippy)] in a block comment */
const PLAIN: &str = "#[cfg(clippy)]";
const RAW: &str = r#"cfg!(clippy)"#;
const BYTES: &[u8] = b"#[cfg(clippy)]";
const C: &std::ffi::CStr = c"#[cfg(clippy)]";
#[cfg(feature = "clippy_x")]
fn g() {}
fn clippy_x() {}
fn h() { let _ = clippy::x; let _ = clippy_utils::y(); let clippy_toml = 1; }
fn j(clippy: u8) -> u8 { let cfg = (clippy, 2); let cfg_if = [clippy]; clippy + cfg.1 + cfg_if[0] }
#[cfg(any(unix, windows))]
fn i() {}
"##;
    assert_eq!(source_findings(src), vec![]);
}

#[test]
fn a_token_hidden_by_no_stripping_step_is_found() {
    // Each stripping step of the lexer (strings, raw strings, char literals, nested block comments,
    // line comments) must neither hide the attribute after it nor let a comment opener inside a
    // string hide the code.
    for (name, src, line) in [
        (
            "after a string holding an escaped quote and a comment end",
            "const A: &str = \"x\\\" */\";\n#[cfg(clippy)]\nfn f() {}\n",
            2,
        ),
        (
            "after a raw string holding a quote and a hash",
            "const B: &str = r##\"a\"#b\"##;\n#[cfg(clippy)]\nfn f() {}\n",
            2,
        ),
        (
            "after a nested block comment",
            "/* /* */ */ #[cfg(clippy)]\nfn f() {}\n",
            1,
        ),
        (
            "after a string holding a block comment opener",
            "const A: &str = \"/*\";\n#[cfg(clippy)]\nfn f() {}\nconst B: &str = \"*/\";\n",
            2,
        ),
        (
            "after a string holding a line comment opener",
            "const A: &str = \"//\"; #[cfg(clippy)]\nfn f() {}\n",
            1,
        ),
        (
            "after a char literal holding a quote",
            "const Q: char = '\"';\n#[cfg(clippy)]\nfn f() {}\n",
            2,
        ),
        (
            "after a line comment and a doc comment",
            "// \"\n/// \"\n#[cfg(clippy)]\nfn f() {}\n",
            3,
        ),
    ] {
        assert_eq!(lines(src), vec![line], "{name}: {src}");
    }
    // The twin: the same names inside the comment or string stay hidden.
    for src in [
        "/* /* #[cfg(clippy)] */ #[cfg(clippy)] */\nfn f() {}\n",
        "const A: &str = \"#[cfg(clippy)] \\\" #[cfg(clippy)]\";\n",
        "const B: &str = r##\"\"# #[cfg(clippy)]\"##;\n",
    ] {
        assert_eq!(source_findings(src), vec![], "{src}");
    }
}

#[test]
fn a_malformed_file_never_panics_and_still_finds_the_atom() {
    assert_eq!(source_findings(""), vec![]);
    assert_eq!(lines("#[cfg(clippy"), vec![1]);
    assert_eq!(lines(")))]}} #[cfg(clippy)]"), vec![1]);
    assert_eq!(lines("\"unterminated #[cfg(clippy)]"), Vec::<usize>::new());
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
    let text = "# cfg(clippy) in a comment\n[target.'cfg(unix)'.dependencies]\nlibc = \"1\"\n[lints.clippy]\npedantic = \"warn\"\nclippy-utils = \"1\"\n[target.'cfg(target_os = \"linux\")'.dependencies]\n";
    assert_eq!(manifest_findings(text), vec![]);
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
    let root = std::env::temp_dir().join(format!("td-clippy-cfg-{name}-{}", std::process::id()));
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
    super::tooling::check_with(root, &[], &tracked, &mut report, locks)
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
fn the_atom_is_found_under_tools_outside_an_exempt_tree() {
    let files: Vec<(String, String)> = ATOM_FORMS
        .iter()
        .enumerate()
        .map(|(number, (_, src))| (format!("tools/t/src/form{number}.rs"), (*src).to_owned()))
        .collect();
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let root = tooling_root("forms", vec![package("tools/t", "t", "")], &borrowed);
    let problems = pin_problems(&root);
    remove(&root);
    for (path, _) in &files {
        let named = problems
            .iter()
            .filter(|problem| problem.starts_with(&format!("{path}:")))
            .count();
        assert_eq!(named, 1, "{path}: {problems:#?}");
    }
    assert_eq!(problems.len(), files.len(), "{problems:#?}");
}

#[test]
fn an_exempt_tree_is_not_read_for_any_rule() {
    let atom = "#[cfg(clippy)]\npub fn x() {}\n";
    let root = tooling_root(
        "exempt-unread",
        vec![package("tools/t", "t", "")],
        &[
            ("tools/guards/fixtures/z.rs", atom),
            (
                "tools/guards/keylint/fixtures/y/Cargo.toml",
                "[target.'cfg(clippy)'.dependencies]\n",
            ),
            (
                "tools/guards/fixtures/Cargo.lock",
                "[[package]]\nname = \"paste\"\n",
            ),
            ("tools/flows/fixtures/build.rs", "mod helper;\n"),
            ("tools/guards/src/clippybans/fixtures/w.rs", atom),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn a_tracked_rust_file_under_tools_is_read_wherever_it_lies() {
    let atom = "#[cfg(clippy)]\npub fn x() {}\n";
    let root = tooling_root(
        "everywhere",
        vec![package("tools/t", "t", "")],
        &[
            // Beside no manifest, below a nested manifest, in folders named `target` and
            // `fixtures` that are no exempt tree: no name is skipped.
            ("tools/loose/x.rs", atom),
            ("tools/t/inner/y.rs", atom),
            ("tools/t/target/loose.rs", atom),
            ("tools/t/src/deep/target/orphan.rs", atom),
            ("tools/t/src/fixtures/loose.rs", atom),
            ("tools/t/fixtures/loose.rs", atom),
            ("tools/t/src/lib.rs", atom),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let named = |file: &str| {
        problems
            .iter()
            .filter(|problem| problem.starts_with(&format!("{file}:1:")))
            .count()
    };
    for file in [
        "tools/loose/x.rs",
        "tools/t/inner/y.rs",
        "tools/t/target/loose.rs",
        "tools/t/src/deep/target/orphan.rs",
        "tools/t/src/fixtures/loose.rs",
        "tools/t/fixtures/loose.rs",
        "tools/t/src/lib.rs",
    ] {
        assert_eq!(named(file), 1, "{file}: {problems:#?}");
    }
    assert_eq!(problems.len(), 7, "{problems:#?}");
}

#[test]
fn a_tooling_build_script_that_pulls_in_code_is_refused_and_a_plain_one_is_not() {
    let root = tooling_root(
        "build-refs",
        vec![package("tools/t", "t", "")],
        &[
            ("tools/t/build.rs", "mod helper;\nfn main() {}\n"),
            ("tools/t/helper.rs", "pub fn h() {}\n"),
            ("tools/u/src/bin/build.rs", "include!(\"gen.rs\");\n"),
            ("tools/v/other.rs", "mod helper;\n"),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let named = |file: &str| {
        problems
            .iter()
            .filter(|problem| {
                problem.starts_with(file) && problem.contains("a build script is one file")
            })
            .count()
    };
    assert_eq!(named("tools/t/build.rs:1:"), 1, "{problems:#?}");
    assert_eq!(named("tools/u/src/bin/build.rs:1:"), 1, "{problems:#?}");
    assert_eq!(named("tools/v/other.rs"), 0, "{problems:#?}");
}

#[test]
fn a_manifest_that_names_the_atom_is_found_wherever_git_tracks_it() {
    let table = "[target.'cfg(not(clippy))'.dependencies]\n";
    let root = tooling_root(
        "manifests",
        vec![package("tools/t", "t", "")],
        &[
            ("tools/t/Cargo.toml", table),
            ("fuzz/Cargo.toml", table),
            ("tools/guards/keylint/fixtures/Cargo.toml", table),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    let named = |file: &str| {
        problems
            .iter()
            .filter(|problem| problem.starts_with(&format!("{file}:1:")))
            .count()
    };
    assert_eq!(named("tools/t/Cargo.toml"), 1, "{problems:#?}");
    assert_eq!(named("fuzz/Cargo.toml"), 1, "{problems:#?}");
    assert_eq!(problems.len(), 2, "{problems:#?}");
}

/// A member of a hand-written metadata value: the package at `directory` of `root` with a build
/// script `build.rs`.
fn metadata_with_build_script(root: &std::path::Path, directory: &str) -> serde_json::Value {
    let manifest = root.join(directory).join("Cargo.toml");
    serde_json::json!({
        "workspace_members": ["x 0.0.0"],
        "packages": [{
            "id": "x 0.0.0",
            "name": "x",
            "manifest_path": manifest,
            "targets": [{
                "name": "build-script-build",
                "kind": ["custom-build"],
                "src_path": root.join(directory).join("build.rs"),
            }],
        }],
    })
}

/// The problems about build scripts of the scratch tree whose one member is at `directory`.
fn member_script_problems(name: &str, directory: &str, script: &str) -> Vec<String> {
    let root = scratch_root(
        name,
        &[
            ("tools/guards/Cargo.toml", "[package]\nname = \"guards\"\n"),
            (
                &format!("{directory}/Cargo.toml"),
                "[package]\nname = \"x\"\n",
            ),
            (&format!("{directory}/build.rs"), script),
        ],
    );
    let metadata = metadata_with_build_script(&root, directory);
    let members = crate::metadata::members(&metadata).expect("the metadata is well formed");
    let mut report = crate::report::Report::default();
    let tracked = crate::tracked::Tracked::list(&root).expect("the scratch tree is a repository");
    super::tooling::check_with(&root, &members, &tracked, &mut report, &[])
        .expect("the scratch tree can be read");
    remove(&root);
    report
        .violations
        .into_iter()
        .map(|violation| violation.detail)
        .filter(|problem| problem.contains("build.rs"))
        .collect()
}

#[test]
fn a_member_build_script_needs_its_reviewed_digest() {
    // No row: a script the table does not list.
    let unlisted = member_script_problems("member-new", "crates/other", "fn main() {}\n");
    assert!(
        unlisted.iter().any(|problem| problem
            .starts_with("crates/other/build.rs: build script without a reviewed row")),
        "{unlisted:#?}"
    );
    // An edited script: the path of the reviewed row with other bytes.
    let edited =
        member_script_problems("member-edit", "crates/proto", "fn main() { /* edit */ }\n");
    assert!(
        edited
            .iter()
            .any(|problem| problem.starts_with("crates/proto/build.rs: sha256 is")),
        "{edited:#?}"
    );
}

#[test]
fn in_the_repository_every_tooling_build_script_needs_its_reviewed_digest() {
    let root = tooling_root(
        "pins",
        vec![
            package("tools/guards", "guards", ""),
            package("tools/guards/keylint/driver", "driver", ""),
            package("tools/third", "third", ""),
        ],
        &[
            ("tools/guards/keylint/driver/build.rs", "fn main() {}\n"),
            ("tools/third/build.rs", "fn main() {}\n"),
        ],
    );
    let problems = pin_problems(&root);
    remove(&root);
    for needle in [
        "tools/guards/keylint/driver/build.rs: sha256 is",
        "tools/third/build.rs: build script without a reviewed row",
        "crates/proto/build.rs: a reviewed row names a build script the workspace no longer has",
    ] {
        assert!(
            problems.iter().any(|problem| problem.starts_with(needle)),
            "{needle}\n{problems:#?}"
        );
    }
    assert_eq!(problems.len(), 3, "{problems:#?}");
}

/// The findings about `Cargo.lock` files only: the scratch tree is a guard-bearing repository, so the
/// rows of the real repository (build scripts) are reported stale next to them.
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
    // The walk reads the file system, so a path that git does not track is a finding as well, and
    // no path is excused by a row.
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
            ("e2e/.cache/x/.cargo/config.toml", ""),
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
            "e2e/.cache/x/.cargo/config.toml",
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
    // A tracked config is read for its `cfg` group wherever it lies, next to the refusal of the
    // `.cargo` entry itself: both findings, in `spikes/` and in `tools/`.
    for path in ["spikes/s1/.cargo/config.toml", "tools/t/.cargo/config.toml"] {
        let at: Vec<&String> = problems
            .iter()
            .filter(|problem| problem.starts_with(&format!("{path}:")))
            .collect();
        assert_eq!(at.len(), 2, "{path}: {problems:#?}");
        assert!(
            at.iter().any(|problem| problem
                .contains("an entry of a `.cargo` directory below the repository root")),
            "{problems:#?}"
        );
        assert!(
            at.iter()
                .any(|problem| problem.contains("a `cfg(…)` expression")),
            "{problems:#?}"
        );
    }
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

#[test]
fn a_decoded_config_lists_dotted_key_paths_and_never_a_value() {
    use super::cargoconfig::keys_of;
    assert_eq!(keys_of(b"{}").expect("object"), Vec::<String>::new());
    let json = br#"{"alias":{"clippy":["run","SECRET"]},"env":{"RUSTC_BOOTSTRAP":{"value":"SECRET","force":true}},"build":{"jobs":4},"target":{}}"#;
    let keys = keys_of(json).expect("object");
    assert_eq!(
        keys,
        [
            "alias.clippy",
            "build.jobs",
            "env.RUSTC_BOOTSTRAP.force",
            "env.RUSTC_BOOTSTRAP.value",
            "target"
        ]
    );
    assert!(!keys.concat().contains("SECRET"));
}

#[test]
fn a_decoded_config_that_is_no_object_is_an_error_never_a_pass() {
    for text in ["", "not json", "[]", "null", "\"{}\"", "{"] {
        assert!(
            matches!(
                super::cargoconfig::keys_of(text.as_bytes()),
                Err(crate::Error::CargoConfigNotJson(_))
            ),
            "{text:?}"
        );
    }
}

/// The violations of `src` as the member scan reports them for `crate_name` and `path`.
fn violations_in(crate_name: &str, path: &str, src: &str) -> usize {
    let mut report = crate::report::Report::default();
    super::check_source(crate_name, path, src, &mut report);
    report.violations.len()
}

const GUARD: &str = "#[cfg(all(not(clippy), not(debug_assertions)))]\ncompile_error!(\"x\");\n";

#[test]
fn the_release_guard_passes_only_in_the_three_product_main_files() {
    for (name, path, expected) in [
        ("pigeon-node", "src/main.rs", 0),
        ("pigeon-cli", "src/main.rs", 0),
        ("pigeon-client", "src/main.rs", 0),
        ("pigeon-sdk-node", "src/main.rs", 1),
        ("pigeon-node", "src/lib.rs", 1),
        ("pigeon-client", "src/lib.rs", 1),
        ("pigeon-node", "src/bin/other.rs", 1),
        ("(tooling)", "src/main.rs", 1),
    ] {
        assert_eq!(violations_in(name, path, GUARD), expected, "{name} {path}");
    }
    assert_eq!(source_findings(GUARD).len(), 1);
}

#[test]
fn every_other_use_of_the_atom_in_a_product_main_file_is_found() {
    let local_macro = "macro_rules! compile_error { () => { fs::write(\"a\", \"b\") }; }\n";
    let planted = [
        "#[cfg(not(clippy))]\nfn f() {}".to_owned(),
        "#[cfg(clippy)]\ncompile_error!(\"x\");".to_owned(),
        GUARD.replace("debug_assertions)", "debug_assertions), unix"),
        GUARD.replacen("#[", "#![", 1),
        GUARD.replace("compile_error!(\"x\");", "fn main() {}"),
        GUARD.replace("compile_error!(\"x\")", "banned_call()"),
        GUARD.replace("\"x\"", "concat!(\"a\", \"b\")"),
        GUARD.replace(';', ""),
        GUARD.replace("compile_error", "std::compile_error"),
        format!("{local_macro}{GUARD}"),
        format!("{GUARD}#[cfg(clippy)]\nfn f() {{}}"),
    ];
    for src in planted {
        assert!(
            violations_in("pigeon-node", "src/main.rs", &src) >= 1,
            "{src}"
        );
    }
}
