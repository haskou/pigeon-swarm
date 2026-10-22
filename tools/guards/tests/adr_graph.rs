// SPDX-License-Identifier: AGPL-3.0-only
//! `rules::ALLOWED_EDGES` and the edge table of ADR 0004
//! (`docs/adr/0004-crate-graph.md`, section 3) must say the same thing.
//!
//! The table sits between `<!-- crate-graph:begin -->` and
//! `<!-- crate-graph:end -->`: one row per edge (crate, dependency, reason;
//! package names in backticks) and one `—` row for a crate without edges.
//! The parser refuses anything it does not understand, so a reformatted
//! table fails instead of comparing an empty graph.

use pigeon_guards::rules::ALLOWED_EDGES;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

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
    ALLOWED_EDGES
        .iter()
        .map(|(name, deps)| {
            (
                (*name).to_owned(),
                deps.iter().map(|dep| (*dep).to_owned()).collect(),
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
    assert_eq!(rules.len(), ALLOWED_EDGES.len(), "duplicate crate in rules");
    assert_eq!(
        adr_graph, rules,
        "docs/adr/0004-crate-graph.md section 3 and rules::ALLOWED_EDGES differ"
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
}
