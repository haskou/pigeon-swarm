// SPDX-License-Identifier: AGPL-3.0-only
//! `ALLOWED_EDGES` of `metadata_check.py` (printed by `--print-tables`) and the edge table of ADR 0004
//! (`docs/adr/0004-crate-graph.md`, section 3) must say the same thing.
//!
//! The table sits between `<!-- crate-graph:begin -->` and
//! `<!-- crate-graph:end -->`: one row per edge (crate, dependency, reason;
//! package names in backticks) and one `—` row for a crate without edges.
//! The parser refuses anything it does not understand, so a reformatted
//! table fails instead of comparing an empty graph.
//!
//! The same holds for `DEV_ONLY_EDGES` and the dev-only table of
//! section 9, between `<!-- crate-graph-dev-only:begin -->` and
//! `<!-- crate-graph-dev-only:end -->`: one row per edge (crate, dependency,
//! feature in backticks, reason).

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

/// The tables of the metadata check, as the script itself prints them.
fn check_tables() -> Value {
    let output = Command::new("python3")
        .args(["-I", "-B"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("metadata_check.py"))
        .arg("--print-tables")
        .output()
        .expect("run python3");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the tables as JSON")
}

fn text(value: &Value) -> String {
    value.as_str().expect("a string").to_owned()
}

const BEGIN: &str = "<!-- crate-graph:begin -->";
const END: &str = "<!-- crate-graph:end -->";
const NO_EDGE: &str = "—";

/// `crate -> crates it may depend on`, as written in the ADR.
type Graph = BTreeMap<String, BTreeSet<String>>;

/// A cell holding one backticked package name.
fn package(cell: &str) -> Result<String, String> {
    let name = cell
        .strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
        .ok_or_else(|| format!("cell `{cell}` is not a backticked package name"))?;
    if name.starts_with("pigeon-") && !name.contains('`') {
        Ok(name.to_owned())
    } else {
        Err(format!("cell `{cell}` is not a pigeon-* package"))
    }
}

/// Parses the edge table of `adr`.
fn parse_graph(adr: &str) -> Result<Graph, String> {
    let (_, after_begin) = adr
        .split_once(BEGIN)
        .ok_or_else(|| format!("missing {BEGIN}"))?;
    let (table, _) = after_begin
        .split_once(END)
        .ok_or_else(|| format!("missing {END} after {BEGIN}"))?;
    if after_begin.contains(BEGIN) {
        return Err(format!("{BEGIN} appears more than once"));
    }
    let mut graph = Graph::new();
    let mut leaves = BTreeSet::new();
    let lines: Vec<&str> = table.lines().filter(|l| !l.trim().is_empty()).collect();
    let [header, separator, rows @ ..] = lines.as_slice() else {
        return Err("table has no header and separator".to_owned());
    };
    if !header.starts_with("| Crate |") || !separator.starts_with("|---") {
        return Err(format!("unexpected table head: `{header}` / `{separator}`"));
    }
    if rows.is_empty() {
        return Err("table has no rows".to_owned());
    }
    for row in rows {
        let inner = row
            .trim()
            .strip_prefix('|')
            .and_then(|r| r.strip_suffix('|'))
            .ok_or_else(|| format!("row `{row}` is not a table row"))?;
        let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
        let [from, to, why] = cells.as_slice() else {
            return Err(format!("row `{row}` has {} cells, expected 3", cells.len()));
        };
        if why.is_empty() {
            return Err(format!("row `{row}` has no justification"));
        }
        let from = package(from)?;
        if *to == NO_EDGE {
            if graph.contains_key(&from) || !leaves.insert(from.clone()) {
                return Err(format!("{from} has a `{NO_EDGE}` row and another row"));
            }
            continue;
        }
        let to = package(to)?;
        if leaves.contains(&from) {
            return Err(format!("{from} has a `{NO_EDGE}` row and another row"));
        }
        if !graph.entry(from.clone()).or_default().insert(to.clone()) {
            return Err(format!("edge {from} -> {to} listed twice"));
        }
    }
    for leaf in leaves {
        graph.insert(leaf, BTreeSet::new());
    }
    Ok(graph)
}

fn rules_graph() -> Graph {
    check_tables()["ALLOWED_EDGES"]
        .as_object()
        .expect("ALLOWED_EDGES is an object")
        .iter()
        .map(|(name, deps)| {
            (
                name.clone(),
                deps.as_array()
                    .expect("a list of crates")
                    .iter()
                    .map(text)
                    .collect(),
            )
        })
        .collect()
}

#[test]
fn rules_match_the_edge_table_of_adr_0004() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/adr/0004-crate-graph.md");
    let adr = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("ADR 0004 must exist at {}: {e}", path.display()));
    let adr_graph = parse_graph(&adr).unwrap_or_else(|e| panic!("ADR 0004 table: {e}"));
    let rules = rules_graph();
    assert!(!rules.is_empty(), "the check prints no graph");
    assert_eq!(
        adr_graph, rules,
        "docs/adr/0004-crate-graph.md section 3 and ALLOWED_EDGES of metadata_check.py differ"
    );
}

const VALID: &str = "x\n<!-- crate-graph:begin -->\n| Crate | May depend on | Why |\n|---|---|---|\n| `pigeon-a` | — | leaf |\n| `pigeon-b` | `pigeon-a` | uses a |\n<!-- crate-graph:end -->\n";

#[test]
fn parser_reads_edges_and_leaves() {
    let graph = parse_graph(VALID).unwrap();
    assert_eq!(graph["pigeon-a"], BTreeSet::new());
    assert_eq!(graph["pigeon-b"], BTreeSet::from(["pigeon-a".to_owned()]));
    assert_eq!(graph.len(), 2);
}

#[test]
fn parser_refuses_input_that_would_compare_as_an_empty_or_partial_graph() {
    let cases = [
        ("no markers", "nothing here".to_owned()),
        ("no end marker", VALID.replace(END, "")),
        (
            "two begin markers",
            VALID.replace("x\n", &format!("x\n{BEGIN}\n")),
        ),
        (
            "no rows",
            format!("{BEGIN}\n| Crate | May depend on | Why |\n|---|---|---|\n{END}\n"),
        ),
        ("empty table", format!("{BEGIN}\n{END}\n")),
        ("renamed header", VALID.replace("| Crate |", "| Package |")),
        (
            "four cells",
            VALID.replace("| uses a |", "| uses a | extra |"),
        ),
        ("missing reason", VALID.replace("| uses a |", "|  |")),
        (
            "not backticked",
            VALID.replace("`pigeon-b` |", "pigeon-b |"),
        ),
        ("not a pigeon crate", VALID.replace("`pigeon-b`", "`serde`")),
        (
            "duplicate edge",
            VALID.replace(
                "| uses a |\n",
                "| uses a |\n| `pigeon-b` | `pigeon-a` | again |\n",
            ),
        ),
        (
            "leaf with an edge",
            VALID.replace(
                "| uses a |\n",
                "| uses a |\n| `pigeon-a` | `pigeon-b` | cycle |\n",
            ),
        ),
        (
            "edge then leaf row",
            VALID.replace(
                "| uses a |\n",
                "| uses a |\n| `pigeon-b` | — | also leaf |\n",
            ),
        ),
        (
            "row without pipes",
            VALID.replace("| `pigeon-a` | — | leaf |", "`pigeon-a` — leaf"),
        ),
    ];
    for (name, text) in cases {
        assert!(
            parse_graph(&text).is_err(),
            "{name}: parsed as {:?}",
            parse_graph(&text)
        );
    }
}

#[test]
fn a_missing_or_extra_edge_makes_the_graphs_differ() {
    // Negative control of the comparison itself.
    let mut rules = rules_graph();
    let adr = rules.clone();
    rules
        .get_mut("pigeon-node")
        .unwrap()
        .remove("pigeon-platform");
    assert_ne!(adr, rules);
    rules
        .get_mut("pigeon-platform")
        .unwrap()
        .insert("pigeon-crypto".to_owned());
    assert_ne!(adr, rules);
    // The real ADR text with a `core -> crypto-base` row: only `crypto` may name the base crate.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/adr/0004-crate-graph.md");
    let row = "| `pigeon-core` | `pigeon-crypto` |";
    let plant = format!("| `pigeon-core` | `pigeon-crypto-base` | planted |\n{row}");
    let text = std::fs::read_to_string(path).unwrap();
    let planted = text.replacen(row, &plant, 1);
    assert_ne!(parse_graph(&planted).unwrap(), rules_graph());
}

const DEV_BEGIN: &str = "<!-- crate-graph-dev-only:begin -->";
const DEV_END: &str = "<!-- crate-graph-dev-only:end -->";

/// `(crate, dependency, feature)` of each dev-only edge, as written in the ADR.
type DevOnlyEdges = BTreeSet<(String, String, String)>;

/// A cell holding one backticked feature name, or `none` for an edge with no feature.
fn feature(cell: &str) -> Result<String, String> {
    if cell == "none" {
        return Ok(String::new());
    }
    let name = cell
        .strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
        .ok_or_else(|| format!("cell `{cell}` is not a backticked feature"))?;
    if !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
        Ok(name.to_owned())
    } else {
        Err(format!("cell `{cell}` is not a feature name"))
    }
}

/// Parses the dev-only edge table of `adr` (section 9).
fn parse_dev_only(adr: &str) -> Result<DevOnlyEdges, String> {
    let (_, after_begin) = adr
        .split_once(DEV_BEGIN)
        .ok_or_else(|| format!("missing {DEV_BEGIN}"))?;
    let (table, _) = after_begin
        .split_once(DEV_END)
        .ok_or_else(|| format!("missing {DEV_END} after {DEV_BEGIN}"))?;
    if after_begin.contains(DEV_BEGIN) {
        return Err(format!("{DEV_BEGIN} appears more than once"));
    }
    let lines: Vec<&str> = table.lines().filter(|l| !l.trim().is_empty()).collect();
    let [header, separator, rows @ ..] = lines.as_slice() else {
        return Err("dev-only table has no header and separator".to_owned());
    };
    if !header.starts_with("| Crate | Dev-dependency | Feature |") || !separator.starts_with("|---")
    {
        return Err(format!(
            "unexpected dev-only table head: `{header}` / `{separator}`"
        ));
    }
    if rows.is_empty() {
        return Err("dev-only table has no rows".to_owned());
    }
    let mut edges = DevOnlyEdges::new();
    for row in rows {
        let inner = row
            .trim()
            .strip_prefix('|')
            .and_then(|r| r.strip_suffix('|'))
            .ok_or_else(|| format!("row `{row}` is not a table row"))?;
        let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
        let [from, to, wanted, why] = cells.as_slice() else {
            return Err(format!("row `{row}` has {} cells, expected 4", cells.len()));
        };
        if why.is_empty() {
            return Err(format!("row `{row}` has no justification"));
        }
        let edge = (package(from)?, package(to)?, feature(wanted)?);
        if !edges.insert(edge) {
            return Err(format!("row `{row}` listed twice"));
        }
    }
    Ok(edges)
}

fn rules_dev_only() -> DevOnlyEdges {
    check_tables()["DEV_ONLY_EDGES"]
        .as_array()
        .expect("DEV_ONLY_EDGES is a list")
        .iter()
        .map(|edge| {
            let [name, target, wanted] = edge.as_array().expect("a triple").as_slice() else {
                panic!("an edge is not (crate, dependency, feature): {edge}");
            };
            (text(name), text(target), text(wanted))
        })
        .collect()
}

#[test]
fn rules_match_the_dev_only_table_of_adr_0004() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/adr/0004-crate-graph.md");
    let adr = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("ADR 0004 must exist at {}: {e}", path.display()));
    let adr_edges = parse_dev_only(&adr).unwrap_or_else(|e| panic!("ADR 0004 section 9: {e}"));
    let rules = rules_dev_only();
    assert!(!rules.is_empty(), "the check prints no dev-only edge");
    assert_eq!(
        adr_edges, rules,
        "docs/adr/0004-crate-graph.md section 9 and DEV_ONLY_EDGES of metadata_check.py differ"
    );
}

const VALID_DEV: &str = "x\n<!-- crate-graph-dev-only:begin -->\n| Crate | Dev-dependency | Feature | Why |\n|---|---|---|---|\n| `pigeon-a` | `pigeon-b` | `test-support` | tests |\n<!-- crate-graph-dev-only:end -->\n";

#[test]
fn dev_only_parser_reads_rows() {
    let edges = parse_dev_only(VALID_DEV).unwrap();
    let edge = |feature: &str| {
        (
            "pigeon-a".to_owned(),
            "pigeon-b".to_owned(),
            feature.to_owned(),
        )
    };
    assert_eq!(edges, BTreeSet::from([edge("test-support")]));
    let no_feature = parse_dev_only(&VALID_DEV.replace("`test-support`", "none")).unwrap();
    assert_eq!(no_feature, BTreeSet::from([edge("")]));
}

#[test]
fn dev_only_parser_refuses_input_that_would_compare_as_an_empty_or_partial_list() {
    let cases = [
        ("no markers", "nothing here".to_owned()),
        ("no end marker", VALID_DEV.replace(DEV_END, "")),
        (
            "two begin markers",
            VALID_DEV.replace("x\n", &format!("x\n{DEV_BEGIN}\n")),
        ),
        ("empty table", format!("{DEV_BEGIN}\n{DEV_END}\n")),
        (
            "no rows",
            format!(
                "{DEV_BEGIN}\n| Crate | Dev-dependency | Feature | Why |\n|---|---|---|---|\n{DEV_END}\n"
            ),
        ),
        (
            "renamed header",
            VALID_DEV.replace("| Feature |", "| Features |"),
        ),
        ("three cells", VALID_DEV.replace(" `test-support` |", "")),
        ("missing reason", VALID_DEV.replace("| tests |", "|  |")),
        (
            "feature not backticked",
            VALID_DEV.replace("`test-support`", "test-support"),
        ),
        (
            "not a feature name",
            VALID_DEV.replace("`test-support`", "`Test Support`"),
        ),
        (
            "not a pigeon crate",
            VALID_DEV.replace("`pigeon-b`", "`serde`"),
        ),
        (
            "duplicate row",
            VALID_DEV.replace(
                "| tests |\n",
                "| tests |\n| `pigeon-a` | `pigeon-b` | `test-support` | again |\n",
            ),
        ),
    ];
    for (name, text) in cases {
        assert!(
            parse_dev_only(&text).is_err(),
            "{name}: parsed as {:?}",
            parse_dev_only(&text)
        );
    }
}

#[test]
fn a_missing_or_changed_dev_only_edge_makes_the_lists_differ() {
    // Negative control of the comparison itself.
    let adr = rules_dev_only();
    let mut fewer = adr.clone();
    let first = fewer.iter().next().cloned().unwrap();
    fewer.remove(&first);
    assert_ne!(adr, fewer);
    let mut other_feature = fewer.clone();
    other_feature.insert((first.0, first.1, "other".to_owned()));
    assert_ne!(adr, other_feature);
}
