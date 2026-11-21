// SPDX-License-Identifier: AGPL-3.0-only
//! The edges ADR 0004 added to spec §2.2, one fixture each, plus the
//! negative control that keeps `platform` a leaf.
//!
//! Every `fixtures/edge-*` directory must be listed in [`ADDED_EDGES`] and
//! every listed fixture must exist (checked in both directions), and each
//! fixture must really declare its edge, as a normal `[dependencies]` entry
//! (a `[dev-dependencies]` entry does not count), so a fixture cannot pass
//! vacuously.

use pigeon_guards::{Options, Report, Rule, check_workspace, rules};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// `(crate, dependency, fixture, crate directory)` for each edge ADR 0004
/// added (section 2, decisions 2 and 3, section 7 for `core -> image` and
/// section 12 for the new-device crate).
const ADDED_EDGES: &[(&str, &str, &str, &str)] = &[
    (
        "pigeon-crypto",
        "pigeon-platform",
        "edge-crypto-platform",
        "crypto",
    ),
    (
        "pigeon-node",
        "pigeon-platform",
        "edge-node-platform",
        "node",
    ),
    ("pigeon-core", "pigeon-image", "edge-core-image", "core"),
    (
        "pigeon-platform",
        "pigeon-win32",
        "edge-platform-win32",
        "platform",
    ),
    // The fixture carries all five edges of section 12 (the new-device crate takes `crypto`,
    // `proto`, `core` and `net`, and `sdk` takes it); the guard must pass them all, and one
    // row declares the chain edge `new-device -> core`.
    (
        "pigeon-new-device",
        "pigeon-core",
        "edge-new-device",
        "new-device",
    ),
];

/// Which table of a manifest a line belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    Package,
    /// `[dependencies]`: the only kind that declares an edge here.
    NormalDependencies,
    /// `[dependencies.<name>]`: a single dependency spelled as its own table.
    NormalDependency,
    /// Any other table, `[dev-dependencies]` and `[build-dependencies]`
    /// among them.
    Other,
}

/// The package name and the normal dependencies a manifest declares.
#[derive(Debug, Default, PartialEq, Eq)]
struct DeclaredEdges {
    package: Option<String>,
    normal_dependencies: BTreeSet<String>,
}

fn unquote(key: &str) -> &str {
    key.trim().trim_matches(|c| c == '"' || c == '\'')
}

/// Net change in open `{`/`[` brackets over one manifest line, ignoring
/// brackets inside quoted strings and after a `#` comment. Positive means the
/// line opens a value that continues on the next lines.
///
/// A `\` escapes the next character inside a `"` basic string (so `"\"}"`
/// stays one string); `'` literal strings have no escapes.
fn bracket_depth_change(line: &str) -> i32 {
    let mut depth = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in line.chars() {
        match (quote, c) {
            (Some(_), _) if escaped => escaped = false,
            (Some('"'), '\\') => escaped = true,
            (Some(open), c) => {
                if c == open {
                    quote = None;
                }
            }
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') => break,
            (None, '{' | '[') => depth += 1,
            (None, '}' | ']') => depth -= 1,
            (None, _) => {}
        }
    }
    depth
}

/// The first segment of a (possibly dotted, possibly quoted) key: `a.b`
/// gives `a`, `"a.b".c` gives `a.b`. `None` for an unterminated quote.
fn first_key_segment(key: &str) -> Option<&str> {
    let key = key.trim();
    match key.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let rest = &key[1..];
            rest.find(quote).map(|end| &rest[..end])
        }
        _ => Some(key.split('.').next().unwrap_or(key).trim()),
    }
}

/// Reads the package name and the `[dependencies]` keys of a manifest,
/// line by line (the guard tool has no TOML parser and the fixtures keep to
/// one key per line).
///
/// Accepted shapes:
/// - whole-line `#` comments, which are skipped;
/// - `[package]` with a `name = "..."` line;
/// - `[dependencies]`, then `name = ...` or the dotted `name.key = ...`; a
///   quoted key is one name (`"a.b" = 1` is the dependency `a.b`);
/// - `[dependencies.<name>]` as its own table; a deeper
///   `[dependencies.foo.bar]` names `foo`;
/// - a value that spans lines (`name = {` ... `}`): the key on its first
///   line counts, the continuation lines are skipped (brackets inside
///   strings, with `\` escapes, and after `#` do not count).
///
/// Fail closed, so a fixture relying on one of these fails loudly instead of
/// passing vacuously: a table header with anything after its `]` (a
/// trailing comment, `[dependencies] # why`) is read as an unknown table and
/// adds no edge; `[dev-dependencies]`, `[build-dependencies]` and
/// `[target.*.dependencies]` are never normal dependencies.
///
/// Panics on a multi-line string (`"""` or `'''` on any non-comment line):
/// its body could look like a table or a key, so the reader refuses it.
fn declared_edges(manifest_text: &str) -> DeclaredEdges {
    let mut edges = DeclaredEdges::default();
    let mut table = Table::Other;
    let mut open_brackets = 0;
    for line in manifest_text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        assert!(
            !line.contains("\"\"\"") && !line.contains("'''"),
            "multi-line strings unsupported by the edges reader: {line}"
        );
        if open_brackets > 0 {
            open_brackets = (open_brackets + bracket_depth_change(line)).max(0);
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            table = match header.strip_suffix(']').map(str::trim) {
                Some("package") => Table::Package,
                Some("dependencies") => Table::NormalDependencies,
                Some(other) => match other.strip_prefix("dependencies.") {
                    Some(name) => {
                        if let Some(name) = first_key_segment(name) {
                            edges.normal_dependencies.insert(name.to_owned());
                        }
                        Table::NormalDependency
                    }
                    None => Table::Other,
                },
                None => Table::Other,
            };
        } else if let Some((key, value)) = line.split_once('=') {
            open_brackets = bracket_depth_change(value).max(0);
            match table {
                Table::Package if key.trim() == "name" => {
                    edges.package = Some(unquote(value).to_owned());
                }
                Table::NormalDependencies => {
                    // `name = ...` and the dotted form `name.path = ...`.
                    if let Some(name) = first_key_segment(key) {
                        edges.normal_dependencies.insert(name.to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    edges
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn run(fixture: &str) -> Report {
    check_workspace(
        &fixtures_dir().join(fixture).join("Cargo.toml"),
        &Options {
            require_all_members: false,
            ..Options::default()
        },
    )
    .unwrap_or_else(|e| panic!("guard could not run on {fixture}: {e}"))
}

fn violations_text(report: &Report) -> String {
    report
        .violations
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_added_edge_has_exactly_one_fixture_and_vice_versa() {
    let listed: BTreeSet<&str> = ADDED_EDGES.iter().map(|edge| edge.2).collect();
    assert_eq!(listed.len(), ADDED_EDGES.len(), "fixture used twice");
    let on_disk: BTreeSet<String> = std::fs::read_dir(fixtures_dir())
        .expect("read fixtures dir")
        .map(|entry| entry.expect("fixture entry").file_name())
        .filter_map(|name| name.to_str().map(str::to_owned))
        .filter(|name| name.starts_with("edge-"))
        .collect();
    let listed: BTreeSet<String> = listed.into_iter().map(str::to_owned).collect();
    assert_eq!(on_disk, listed, "fixtures/edge-* and ADDED_EDGES differ");
}

#[test]
fn every_added_edge_is_allowed_by_the_rules() {
    for (from, to, _, _) in ADDED_EDGES {
        assert!(
            rules::allowed_deps(from).is_some_and(|deps| deps.contains(to)),
            "{from} -> {to} is not in ALLOWED_EDGES"
        );
    }
}

#[test]
fn every_edge_fixture_declares_its_edge_and_passes_the_guard() {
    for (from, to, fixture, directory) in ADDED_EDGES {
        let manifest = fixtures_dir()
            .join(fixture)
            .join("crates")
            .join(directory)
            .join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest)
            .unwrap_or_else(|e| panic!("{}: {e}", manifest.display()));
        let declared = declared_edges(&text);
        assert_eq!(
            declared.package.as_deref(),
            Some(*from),
            "{fixture}: {} is not the manifest of {from}",
            manifest.display()
        );
        assert!(
            declared.normal_dependencies.contains(*to),
            "{fixture}: {} does not declare {from} -> {to} under [dependencies]",
            manifest.display()
        );
        let report = run(fixture);
        assert!(
            report.violations.is_empty(),
            "{fixture}: unexpected violations:\n{}",
            violations_text(&report)
        );
        assert!(report.deps_checked >= 2, "{fixture}: nothing checked");
    }
}

#[test]
fn platform_stays_a_leaf_and_core_never_names_platform() {
    let report = run("bad-platform-edges");
    let text = violations_text(&report);
    let mut pairs: Vec<(Rule, &str)> = report
        .violations
        .iter()
        .map(|violation| (violation.rule, violation.crate_name.as_str()))
        .collect();
    pairs.sort_by_key(|(_, name)| *name);
    assert_eq!(
        pairs,
        vec![
            (Rule::Direction, "pigeon-core"),
            (Rule::Direction, "pigeon-platform"),
            (Rule::Direction, "pigeon-platform"),
        ],
        "{text}"
    );
    for needle in [
        "pigeon-core: depends on pigeon-platform (normal)",
        "pigeon-platform: depends on pigeon-proto (normal)",
        "pigeon-platform: depends on pigeon-crypto (dev)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // crypto -> platform is in the same fixture and is allowed.
    assert!(!text.contains("pigeon-crypto: depends on"), "{text}");
}

#[test]
fn image_stays_a_leaf_and_only_core_names_it() {
    let report = run("bad-image-edges");
    let text = violations_text(&report);
    let mut pairs: Vec<(Rule, &str)> = report
        .violations
        .iter()
        .map(|violation| (violation.rule, violation.crate_name.as_str()))
        .collect();
    pairs.sort_by_key(|(_, name)| *name);
    assert_eq!(
        pairs,
        vec![
            (Rule::Direction, "pigeon-image"),
            (Rule::Direction, "pigeon-image"),
            (Rule::Direction, "pigeon-image"),
            (Rule::Direction, "pigeon-node"),
        ],
        "{text}"
    );
    for needle in [
        "pigeon-node: depends on pigeon-image (normal)",
        "pigeon-image: depends on pigeon-platform (normal)",
        "pigeon-image: depends on pigeon-proto (normal)",
        "pigeon-image: depends on pigeon-core (dev)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // core -> image is in the same fixture and is allowed.
    assert!(!text.contains("pigeon-core: depends on"), "{text}");
}

#[test]
fn win32_stays_a_leaf_and_only_platform_names_it() {
    let report = run("bad-win32-edges");
    let text = violations_text(&report);
    let mut pairs: Vec<(Rule, &str)> = report
        .violations
        .iter()
        .map(|violation| (violation.rule, violation.crate_name.as_str()))
        .collect();
    pairs.sort_by_key(|(_, name)| *name);
    assert_eq!(
        pairs,
        vec![
            (Rule::Direction, "pigeon-cli"),
            (Rule::Direction, "pigeon-crypto"),
            (Rule::Direction, "pigeon-win32"),
            (Rule::Direction, "pigeon-win32"),
        ],
        "{text}"
    );
    for needle in [
        "pigeon-crypto: depends on pigeon-win32 (normal)",
        "pigeon-cli: depends on pigeon-win32 (normal)",
        "pigeon-win32: depends on pigeon-proto (normal)",
        "pigeon-win32: depends on pigeon-platform (dev)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // platform -> win32 and crypto -> platform are in the same fixture and are allowed.
    assert!(!text.contains("pigeon-platform: depends on"), "{text}");
    assert!(
        !text.contains("pigeon-crypto: depends on pigeon-platform"),
        "{text}"
    );
}

#[test]
fn new_device_names_no_store_and_no_platform_and_only_sdk_names_it() {
    // ADR 0004 section 12, criterion 2 of card PS-778: a store edge from the new-device crate
    // fails `just guards`, and so does the platform edge, as a normal and as a dev dependency
    // (the dev edge is the tempting route to the clock doubles of its tests).
    let report = run("bad-new-device-edges");
    let text = violations_text(&report);
    let mut pairs: Vec<(Rule, &str)> = report
        .violations
        .iter()
        .map(|violation| (violation.rule, violation.crate_name.as_str()))
        .collect();
    pairs.sort_by_key(|(_, name)| *name);
    assert_eq!(
        pairs,
        vec![
            (Rule::Direction, "pigeon-new-device"),
            (Rule::Direction, "pigeon-new-device"),
            (Rule::Direction, "pigeon-new-device"),
            (Rule::Direction, "pigeon-node"),
        ],
        "{text}"
    );
    for needle in [
        "pigeon-new-device: depends on pigeon-store (normal)",
        "pigeon-new-device: depends on pigeon-platform (normal)",
        "pigeon-new-device: depends on pigeon-platform (dev)",
        "pigeon-node: depends on pigeon-new-device (normal)",
    ] {
        assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
    }
    // new-device -> core is in the same fixture and is allowed.
    assert!(
        !text.contains("pigeon-new-device: depends on pigeon-core"),
        "{text}"
    );
}

const PACKAGE: &str = "[package]\nname = \"pigeon-crypto\"\nversion = \"0.0.0\"\n";

#[test]
fn a_normal_dependency_counts_as_a_declared_edge() {
    let manifest = format!(
        "{PACKAGE}\n[dependencies]\npigeon-proto = {{ path = \"../proto\" }}\n\
         pigeon-platform = {{ path = \"../platform\" }}\n"
    );
    let declared = declared_edges(&manifest);
    assert_eq!(declared.package.as_deref(), Some("pigeon-crypto"));
    assert!(declared.normal_dependencies.contains("pigeon-platform"));
    assert!(declared.normal_dependencies.contains("pigeon-proto"));
}

#[test]
fn a_dev_dependency_does_not_count_as_a_declared_edge() {
    let manifest = format!(
        "{PACKAGE}\n[dependencies]\npigeon-proto = {{ path = \"../proto\" }}\n\
         \n[dev-dependencies]\npigeon-platform = {{ path = \"../platform\" }}\n"
    );
    let declared = declared_edges(&manifest);
    assert!(!declared.normal_dependencies.contains("pigeon-platform"));
    assert!(declared.normal_dependencies.contains("pigeon-proto"));
}

#[test]
fn build_and_target_dependencies_do_not_count_as_declared_edges() {
    let manifest = format!(
        "{PACKAGE}\n[build-dependencies]\npigeon-platform = {{ path = \"../platform\" }}\n\
         \n[target.'cfg(unix)'.dependencies]\npigeon-net = {{ path = \"../net\" }}\n"
    );
    assert!(declared_edges(&manifest).normal_dependencies.is_empty());
}

#[test]
fn dependency_spelled_as_its_own_table_or_dotted_key_counts() {
    let manifest = format!(
        "{PACKAGE}\n[dependencies]\npigeon-proto.path = \"../proto\"\n\
         \n[dependencies.pigeon-platform]\npath = \"../platform\"\n\
         \n[dev-dependencies.pigeon-net]\npath = \"../net\"\n"
    );
    let declared = declared_edges(&manifest);
    assert_eq!(
        declared.normal_dependencies,
        ["pigeon-platform", "pigeon-proto"]
            .map(str::to_owned)
            .into()
    );
}

#[test]
fn a_name_key_outside_the_package_table_is_not_the_package_name() {
    let manifest = "[dependencies]\nname = \"x\"\n";
    assert_eq!(declared_edges(manifest).package, None);
}

#[test]
fn a_commented_dependencies_header_fails_closed_and_adds_no_edge() {
    let manifest = format!(
        "{PACKAGE}\n[dependencies] # why\npigeon-platform = {{ path = \"../platform\" }}\n"
    );
    assert!(declared_edges(&manifest).normal_dependencies.is_empty());
}

#[test]
fn a_comment_line_inside_dependencies_adds_no_edge() {
    let manifest = format!(
        "{PACKAGE}\n[dependencies]\n# pigeon-net = 1\npigeon-proto = {{ path = \"../proto\" }}\n"
    );
    assert_eq!(
        declared_edges(&manifest).normal_dependencies,
        ["pigeon-proto"].map(str::to_owned).into()
    );
}

#[test]
fn a_multi_line_inline_table_counts_its_key_once_and_skips_continuation_lines() {
    let manifest = format!(
        "{PACKAGE}\n[dependencies]\npigeon-platform = {{\n    path = \"../platform\",\n    \
         features = [\n        \"a\",\n    ],\n}}\npigeon-proto = {{ path = \"../proto\" }}\n"
    );
    assert_eq!(
        declared_edges(&manifest).normal_dependencies,
        ["pigeon-platform", "pigeon-proto"]
            .map(str::to_owned)
            .into()
    );
}

#[test]
fn a_multi_line_value_in_a_dev_table_adds_no_edge_and_does_not_leak_out() {
    let manifest = format!(
        "{PACKAGE}\n[dev-dependencies]\npigeon-platform = {{\n    path = \"../platform\",\n}}\n\
         \n[dependencies]\npigeon-proto = {{ path = \"../proto\" }}\n"
    );
    assert_eq!(
        declared_edges(&manifest).normal_dependencies,
        ["pigeon-proto"].map(str::to_owned).into()
    );
}

#[test]
fn brackets_in_strings_and_comments_do_not_open_a_multi_line_value() {
    let manifest = format!(
        "{PACKAGE}\n[dependencies]\npigeon-proto = {{ path = \"../p{{x\" }} # {{\n\
         pigeon-platform = {{ path = \"../platform\" }}\n"
    );
    assert!(
        declared_edges(&manifest)
            .normal_dependencies
            .contains("pigeon-platform")
    );
}

fn only(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn an_escaped_quote_does_not_end_a_string_that_hides_a_bracket() {
    // Probe from CR-PS127: `"\"}"` is one string, so the table stays open and
    // `pigeon-platform = 1,` is a continuation line, not an edge.
    let manifest =
        format!("{PACKAGE}\n[dependencies]\nfoo = {{ a = \"\\\"}}\",\n pigeon-platform = 1,\n}}\n");
    assert_eq!(
        declared_edges(&manifest).normal_dependencies,
        only(&["foo"])
    );
}

#[test]
fn a_literal_string_has_no_escapes() {
    let manifest =
        format!("{PACKAGE}\n[dependencies]\nfoo = {{ a = 'x\\' }}\npigeon-platform = 1\n");
    assert_eq!(
        declared_edges(&manifest).normal_dependencies,
        only(&["foo", "pigeon-platform"])
    );
}

#[test]
#[should_panic(expected = "multi-line strings unsupported")]
fn a_multi_line_basic_string_is_refused_not_parsed_as_toml() {
    // CR-PS127 probe: the body would otherwise read as a table and an edge.
    let _ = declared_edges(
        "[package]\nname = \"pigeon-crypto\"\ndescription = \"\"\"\n[dependencies]\npigeon-platform = 1\n\"\"\"\n",
    );
}

#[test]
#[should_panic(expected = "multi-line strings unsupported")]
fn a_multi_line_literal_string_inside_dependencies_is_refused() {
    let _ = declared_edges("[dependencies]\nfoo = '''\npigeon-platform = 1\n'''\n");
}

#[test]
fn a_quoted_dotted_key_is_one_dependency_name_not_its_first_segment() {
    let manifest = "[dependencies]\n\"pigeon-platform.x\" = 1\n\"pigeon-proto\".path = \"../p\"\n";
    assert_eq!(
        declared_edges(manifest).normal_dependencies,
        only(&["pigeon-platform.x", "pigeon-proto"])
    );
}

#[test]
fn a_deeper_dependency_table_names_the_first_segment() {
    let manifest = "[dependencies.foo.bar]\nx = 1\n[dependencies.\"a.b\"]\npath = \"p\"\n";
    assert_eq!(
        declared_edges(manifest).normal_dependencies,
        only(&["foo", "a.b"])
    );
}

#[test]
fn a_commented_dependency_table_header_fails_closed_and_adds_no_edge() {
    let manifest = "[dependencies.pigeon-platform] # why\npath = \"../platform\"\n";
    assert!(declared_edges(manifest).normal_dependencies.is_empty());
}
