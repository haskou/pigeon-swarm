// SPDX-License-Identifier: AGPL-3.0-only
//! The judgement of the expanded macro crates against the reviewed rows (PS-855, holder H-MO): one
//! judgement per expansion record, which the driver runs in every unit, and one over the union of the
//! unit reports of every run, which the helper runs (the stale rows, the closure rows, the agreement of
//! the driver and the table). Compiler-free, so a test can plant any fact.

use super::lock::{Lock, LockError, Package};
use super::origin::Origin;
use super::rows::{Class, Row, Rows};
use crate::unit_graph::RunScope;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// The version of the report section; a driver and a helper that differ fail the run.
pub const SCHEMA: u32 = 1;

/// A crate whose macro expanded in a unit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expanded {
    /// Package name.
    pub package: String,
    /// Locked version.
    pub version: String,
    /// The lock `source`.
    pub source: String,
    /// The lock `checksum`.
    pub checksum: String,
    /// True when the compiler loaded the crate as a host library (a procedural-macro crate).
    pub proc_macro: bool,
}

impl Expanded {
    /// The record of `origin`, with the class the compiler showed.
    #[must_use]
    pub fn new(origin: Origin, proc_macro: bool) -> Self {
        Self {
            package: origin.name,
            version: origin.version,
            source: origin.source,
            checksum: origin.checksum,
            proc_macro,
        }
    }

    fn label(&self) -> String {
        format!("{} {}", self.package, self.version)
    }

    fn class(&self) -> Class {
        if self.proc_macro {
            Class::ProcMacro
        } else {
            Class::Declarative
        }
    }
}

/// The facts the driver files for one unit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacroSection {
    /// [`SCHEMA`] of the driver that wrote this.
    pub schema: u32,
    /// SHA-256 (hex) of the rows text the driver judged against.
    pub rows_digest: String,
    /// True when the driver judged the expansions (`KEYLINT_MACRO_ORIGIN=judge`); false when it only
    /// collected them for the driver's own fixture tests. The helper refuses a run with an unjudged unit.
    pub judged: bool,
    /// How many local expansions the compiler recorded for the unit (the enumeration ran).
    pub local_expansions: u32,
    /// The crates of the non-local, non-sysroot macros that expanded, sorted, without duplicates.
    pub expanded: Vec<Expanded>,
}

impl MacroSection {
    /// A section with no expansion, for the rows text the driver judged against.
    #[must_use]
    pub fn empty(rows_text: &str) -> Self {
        Self {
            schema: SCHEMA,
            rows_digest: digest(rows_text),
            judged: true,
            local_expansions: 0,
            expanded: Vec::new(),
        }
    }
}

/// SHA-256 of `text` as lowercase hex.
#[must_use]
pub fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// What is wrong with an expansion of `found`, or nothing. One line per problem; `changed` names the
/// reviewed value and the locked one.
#[must_use]
pub fn judge(rows: &Rows, found: &Expanded) -> Vec<String> {
    let same_version: Vec<&Row> = rows
        .0
        .iter()
        .filter(|row| row.package == found.package && row.version == found.version)
        .collect();
    let Some(row) = same_version.first() else {
        let other: Vec<String> = rows
            .0
            .iter()
            .filter(|row| row.package == found.package)
            .map(Row::label)
            .collect();
        return vec![if other.is_empty() {
            format!(
                "unlisted: a macro of {} (registry crate, checksum {}) expands in member code and expanded-macro-crates.toml has no row for it; review the pinned bytes (guide of the file), then add a row",
                found.label(),
                found.checksum
            )
        } else {
            format!(
                "changed row: a macro of {} expands in member code, the rows pin {}; review the new release, then replace the row",
                found.label(),
                other.join(", ")
            )
        }];
    };
    let mut problems = Vec::new();
    if row.source != found.source {
        problems.push(format!(
            "changed row: {} is locked from `{}`, the row says `{}`",
            found.label(),
            found.source,
            row.source
        ));
    }
    if row.checksum != found.checksum {
        problems.push(format!(
            "changed row: {} is locked with checksum {}, the row says {}",
            found.label(),
            found.checksum,
            row.checksum
        ));
    }
    if row.class != found.class() {
        problems.push(format!(
            "class: the compiler loaded {} as a {} crate, the row says {}",
            found.label(),
            found.class().name(),
            row.class.name()
        ));
    }
    problems
}

/// What the row says against what the lock has, for a row that is not otherwise used.
fn row_against_lock<'a>(row: &Row, lock: &'a Lock) -> Result<&'a Package, String> {
    let same_version = lock.find(&row.package, &row.version);
    let Some(package) = same_version
        .iter()
        .copied()
        .find(|package| package.source.as_deref() == Some(row.source.as_str()))
    else {
        let other: Vec<String> = lock
            .packages
            .iter()
            .filter(|package| package.name == row.package)
            .map(|package| format!("{} {}", package.name, package.version))
            .collect();
        return Err(if other.is_empty() {
            format!(
                "stale row: {} is not in Cargo.lock at all; remove the row",
                row.label()
            )
        } else {
            format!(
                "changed row: the row pins {} from `{}`, the lock has {}; review the new release, then replace the row",
                row.label(),
                row.source,
                other.join(", ")
            )
        });
    };
    if package.checksum.as_deref() != Some(row.checksum.as_str()) {
        return Err(format!(
            "changed row: {} is locked with checksum {}, the row says {}",
            row.label(),
            package.checksum.as_deref().unwrap_or("(none)"),
            row.checksum
        ));
    }
    Ok(package)
}

/// The problems of the whole run: the sections of every unit of every run (`sections`) judged against
/// the rows and the lock. A run whose units expanded nothing proves nothing and fails.
#[must_use]
pub fn union_problems(
    rows: &Rows,
    rows_text: &str,
    lock: &Lock,
    sections: &[&MacroSection],
) -> Vec<String> {
    union_problems_for(rows, rows_text, lock, sections, &RunScope::Whole)
}

/// [`union_problems`] for the part of the workspace a run judges (SL-HOLD-SPEED2 item 5). Every expansion of
/// every unit is judged against the rows whatever its package, and the rows and the lock are checked against
/// each other. A stale row (a row that no unit of any run expanded and that lies in no closure) is judged
/// only on a run of the whole workspace: the rows are per macro crate, not per member, so no row belongs to
/// the selected packages, and a smaller run expands fewer crates by construction.
#[must_use]
pub fn union_problems_for(
    rows: &Rows,
    rows_text: &str,
    lock: &Lock,
    sections: &[&MacroSection],
    scope: &RunScope,
) -> Vec<String> {
    let mut problems = Vec::new();
    let want = digest(rows_text);
    for section in sections {
        if section.schema != SCHEMA {
            problems.push(format!(
                "a unit report has macro schema {}, this helper reads {SCHEMA}: driver and helper differ",
                section.schema
            ));
        }
        if section.rows_digest != want {
            problems.push(
                "a unit was judged against another expanded-macro-crates.toml than this helper reads: driver and helper differ"
                    .to_owned(),
            );
        }
        if !section.judged {
            problems.push(
                "a unit was collected but not judged (KEYLINT_MACRO_ORIGIN=collect is for the driver's own fixture tests, never for a run of the lint)"
                    .to_owned(),
            );
        }
        if section.local_expansions == 0 {
            problems.push(
                "a unit report holds no local expansion: the driver did not enumerate the expansion table"
                    .to_owned(),
            );
        }
    }
    let expanded: BTreeSet<&Expanded> = sections
        .iter()
        .flat_map(|section| section.expanded.iter())
        .collect();
    if expanded.is_empty() {
        problems
            .push("no unit expanded a macro of a registry crate: the check saw nothing".to_owned());
    }
    for found in &expanded {
        problems.extend(judge(rows, found));
    }
    problems.extend(stale_and_closure(rows, lock, &expanded, scope.is_whole()));
    problems.sort();
    problems.dedup();
    problems
}

fn stale_and_closure(
    rows: &Rows,
    lock: &Lock,
    expanded: &BTreeSet<&Expanded>,
    judge_stale: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut closure: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for found in expanded.iter().filter(|found| found.proc_macro) {
        let Some(start) = lock
            .find(&found.package, &found.version)
            .into_iter()
            .find(|package| package.source.as_deref() == Some(found.source.as_str()))
        else {
            continue;
        };
        match lock.closure(start) {
            Ok(set) => {
                for key in set {
                    closure.entry(key).or_default().push(found.label());
                }
            }
            Err(LockError::Edge { entry, owner }) => problems.push(format!(
                "Cargo.lock: the dependency entry `{entry}` of {owner} does not name exactly one package"
            )),
            Err(error) => problems.push(error.to_string()),
        }
    }
    for row in &rows.0 {
        if let Err(problem) = row_against_lock(row, lock) {
            problems.push(problem);
            continue;
        }
        let key = (row.package.clone(), row.version.clone());
        let used = expanded
            .iter()
            .any(|found| found.package == row.package && found.version == row.version);
        let in_closure = closure.contains_key(&key);
        match row.class {
            Class::ProcMacro | Class::Declarative if judge_stale && !used && !in_closure => problems.push(format!(
                "stale row: {} ({}) expands in no unit of any run and lies in no closure of an expanded procedural-macro crate; remove the row",
                row.label(),
                row.class.name()
            )),
            Class::ExpansionClosure if judge_stale && !in_closure => problems.push(format!(
                "stale row: {} (expansion-closure) lies in no lock closure of an expanded procedural-macro crate; remove the row",
                row.label()
            )),
            _ => {}
        }
    }
    for ((name, version), users) in &closure {
        if rows
            .0
            .iter()
            .any(|row| &row.package == name && &row.version == version)
        {
            continue;
        }
        problems.push(format!(
            "unlisted: {name} {version} is in the lock closure of {} (loaded when the macro expands) and has no row; review it and add a row of class expansion-closure",
            users.join(", ")
        ));
    }
    problems
}
