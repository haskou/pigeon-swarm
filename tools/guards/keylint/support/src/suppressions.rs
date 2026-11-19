// SPDX-License-Identifier: AGPL-3.0-only
//! The suppression-site rule of the keylint driver (PS-833): which attributes may silence the
//! `disallowed_methods` and `disallowed_types` lists of `clippy.toml`, decided on facts the compiler
//! collected, never on source text.
//!
//! The driver only collects facts and files them in the unit report ([`SuppressionSection`]): one
//! [`Entry`] per `allow`/`expect`/`warn` entry that names a guarded lint, an old name of one or a group
//! that contains one, taken from the attribute map of every HIR owner, and one [`ParsedFile`] per row
//! file with the counts of the rustc parser, which sees the branches `cfg` removed. Everything that
//! decides is here, compiler-free, so a test can plant any fact:
//!
//! - [`UnitJudge`] is the per-unit judge (R1, R3, R4, R5 and the macro rule A1) that the driver runs
//!   on each entry and turns into errors at the attribute;
//! - [`union_problems`] is the judge over all unit reports of all runs (R2, R6, R7 and the gated pair).
//!
//! Spec section 2.2 (the `clippy.toml` lists are architecture rules), ADR 0002 section 2.4.

use crate::pinned_sites::{GuardedLint, NodeKind, Row, Site, Table};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;

/// The version of the report section. A driver and a helper of different versions disagree on what a
/// field means, so a mismatch fails (R7).
pub const SCHEMA: u32 = 1;

/// How many report folders the `--reports` flag names: all features and default features, each in the
/// dev profile and in the release profile (R7).
pub const REQUIRED_PLAIN_RUNS: usize = 4;

/// How many report folders the `--wasm-reports` flag names: the `wasm32-unknown-unknown` run of
/// `pigeon-platform`, the code only that run compiles has no other driver run (A10).
pub const REQUIRED_WASM_RUNS: usize = 1;

/// The package whose code only the `wasm32-unknown-unknown` run compiles (A10 of PS-833).
pub const WASM_PACKAGE: &str = "pigeon-platform";

/// The attribute names that lower a lint level. `force_warn` is no attribute on the pinned compiler
/// (only a command-line flag); the parser pass counts it anyway so a later compiler cannot open it.
pub const LEVEL_ATTRIBUTES: [&str; 4] = ["allow", "expect", "warn", "force_warn"];

/// The facts the driver files for one unit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionSection {
    /// [`SCHEMA`] of the driver that wrote this.
    pub schema: u32,
    /// The commit of the rustc the driver was built against.
    pub driver: String,
    /// SHA-256 (hex) of the table text the driver judged against.
    pub rows_digest: String,
    /// Every entry of the unit that names a guarded lint, an old name or a group.
    pub entries: Vec<Entry>,
    /// The parser pass over the row files of the unit's package.
    pub parsed: Vec<ParsedFile>,
}

impl SuppressionSection {
    /// A section with no entry, written by the current driver for the given table text and compiler.
    #[must_use]
    pub fn empty(driver: &str, rows_text: &str) -> Self {
        Self {
            schema: SCHEMA,
            driver: driver.to_owned(),
            rows_digest: text_digest(rows_text),
            entries: Vec::new(),
            parsed: Vec::new(),
        }
    }
}

/// One lint entry of one attribute, as the HIR of the unit holds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The file the attribute is written in, relative to the package folder, with `/`.
    pub file: String,
    /// Byte offset of the attribute in that file: with the file it identifies the attribute, whatever
    /// unit compiles it.
    pub start: u32,
    /// The lint path as written (`clippy::disallowed_methods`, `clippy::all`, `warnings`).
    pub lint: String,
    /// `allow`, `expect` or `warn`.
    pub level: String,
    /// The [`NodeKind`] name of the node the attribute is attached to.
    pub kind: String,
    /// The nearest HIR owner of the attribute: a definition path with impl disambiguators.
    pub owner: String,
    /// Hex SHA-256 of the covered node ([`node_digest`]); empty for the gated module entries.
    pub digest: String,
    /// The attribute carries a non-empty `reason = "..."`.
    pub reason: bool,
    /// The attribute is an inner attribute (`#![...]`).
    pub inner: bool,
    /// The attribute's span comes from a macro expansion (R5).
    pub from_expansion: bool,
    /// What inside the covered node is not source text of the node or a standard-library macro or
    /// desugaring: a macro of this workspace or a dependency, an `include!` (rule A1). Empty when clean.
    pub foreign_code: Vec<String>,
}

/// What the parser pass counted in one row file, across every `cfg` branch, `cfg_attr` argument and
/// macro argument or body.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedFile {
    /// The file, relative to the package folder.
    pub file: String,
    /// Entries naming `clippy::disallowed_methods` in an `allow`/`expect`/`warn` of plain code.
    pub methods: u32,
    /// Entries naming `clippy::disallowed_types` in an `allow`/`expect`/`warn` of plain code.
    pub types: u32,
    /// Entries naming an old name, a bare name or a group: no row admits them.
    pub refused: u32,
    /// Guarded entries inside a macro invocation or a `macro_rules!` body: a macro can rewrite them.
    pub in_macro: u32,
    /// A guarded lint name anywhere else than in the arguments of an attribute (the Mention form).
    pub mentions: u32,
}

impl ParsedFile {
    /// An empty count for `file`.
    #[must_use]
    pub fn new(file: &str) -> Self {
        Self {
            file: file.to_owned(),
            ..Self::default()
        }
    }

    /// Counts one entry of an `allow`/`expect`/`warn`/`force_warn` argument list.
    pub fn record_entry(&mut self, path: &str, in_macro: bool) {
        match classify_lint_path(path) {
            LintClass::Guarded(_) if in_macro => self.in_macro += 1,
            LintClass::Guarded(GuardedLint::Methods) => self.methods += 1,
            LintClass::Guarded(GuardedLint::Types) => self.types += 1,
            LintClass::Renamed | LintClass::Group => self.refused += 1,
            LintClass::Other => {}
        }
    }

    /// How many plain entries name `lint`.
    #[must_use]
    pub fn count(&self, lint: GuardedLint) -> u32 {
        match lint {
            GuardedLint::Methods => self.methods,
            GuardedLint::Types => self.types,
        }
    }
}

/// What a lint path in an attribute stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LintClass {
    /// `clippy::disallowed_methods` or `clippy::disallowed_types`, exactly.
    Guarded(GuardedLint),
    /// An old name of a guarded lint (`clippy::disallowed_method`) or a guarded name without the
    /// `clippy::` prefix: rustc resolves some of these to the lint, and no row admits them.
    Renamed,
    /// A group that contains a guarded lint: `clippy::all`, `clippy::style`, `warnings`, and the bare
    /// `all` and `style` that rustc reads as the clippy groups.
    Group,
    /// Any other lint: not this rule's business.
    Other,
}

/// The old names of the guarded lints; rustc still accepts them as aliases of the current ones.
const OLD_NAMES: [&str; 2] = ["disallowed_method", "disallowed_type"];

/// The clippy groups that contain a guarded lint. Written bare (`allow(style)`), rustc maps an unknown
/// tool-less name `X` to `clippy::X` when that lint or group exists (`check_tool_name_for_backwards_compat`
/// of the pinned compiler), so the bare form silences the same lints (SL-PS833 F1).
const GUARDED_GROUPS: [&str; 2] = ["all", "style"];

/// Classifies a lint path as written in an attribute (spaces around `::` do not matter).
#[must_use]
pub fn classify_lint_path(path: &str) -> LintClass {
    let compact: String = path.chars().filter(|c| !c.is_whitespace()).collect();
    let segments: Vec<&str> = compact.split("::").collect();
    match segments.as_slice() {
        ["clippy", name] => {
            if let Some(lint) = GuardedLint::parse(name) {
                LintClass::Guarded(lint)
            } else if OLD_NAMES.contains(name) {
                LintClass::Renamed
            } else if GUARDED_GROUPS.contains(name) {
                LintClass::Group
            } else {
                LintClass::Other
            }
        }
        ["warnings"] => LintClass::Group,
        [name] if GUARDED_GROUPS.contains(name) => LintClass::Group,
        [name] if is_guarded_name(name) => LintClass::Renamed,
        _ => LintClass::Other,
    }
}

/// True when `name` is a guarded lint name, a current or an old one, written as a bare identifier
/// (the Mention form of the parser pass).
#[must_use]
pub fn is_guarded_name(name: &str) -> bool {
    GuardedLint::parse(name).is_some() || OLD_NAMES.contains(&name)
}

/// Lower-case hex SHA-256 of `text`.
#[must_use]
pub fn text_digest(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The digest a site pins: SHA-256 over the source text of the covered node, a zero byte, and the
/// definitions every path and method call inside the node resolves to (sorted, one per line). The text
/// alone would not see a `use other as callee;` or a shadowing item written outside the node that
/// swaps what an unchanged statement calls.
#[must_use]
pub fn node_digest(node_text: &str, resolved: &BTreeSet<String>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(node_text.as_bytes());
    hasher.update([0_u8]);
    for definition in resolved {
        hasher.update(definition.as_bytes());
        hasher.update(b"\n");
    }
    hex(&hasher.finalize())
}

/// Classification of a `Parsed` HIR attribute by the variant name of its `Debug` text. Lint-level
/// attributes are `Unparsed` on the pinned compiler (`rustc_lint::levels` reads them through
/// `name()` and `meta_item_list()`, which are `None` for `Parsed`). A later compiler that parses them
/// into a variant named like a lint level would hide them from the driver, so such a variant stops the
/// run (R7: unknown attribute representation).
#[must_use]
pub fn parsed_attribute_hides_a_lint_level(debug_text: &str) -> bool {
    const BENIGN: [&str; 2] = ["AllowInternalUnsafe", "AllowInternalUnstable"];
    let name: String = debug_text
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if BENIGN.contains(&name.as_str()) {
        return false;
    }
    [
        "Allow",
        "Expect",
        "Warn",
        "Deny",
        "Forbid",
        "ForceWarn",
        "Lint",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

fn describe(package: &str, entry: &Entry) -> String {
    format!(
        "{package} {}@{} (`{}` on {} `{}`)",
        entry.file, entry.start, entry.lint, entry.kind, entry.owner
    )
}

/// True when `entry` is one of the gated entries of the table: the module `keys` of the key adapter,
/// an inner `allow` with a reason (R7 accepts exactly these entries on that module and nothing else).
fn matches_gated(table: &Table, package: &str, entry: &Entry) -> bool {
    let LintClass::Guarded(lint) = classify_lint_path(&entry.lint) else {
        return false;
    };
    table
        .gated_entry(package, &entry.file, lint)
        .is_some_and(|gated| {
            gated.owner == entry.owner
                && entry.kind == NodeKind::Module.name()
                && entry.level == "allow"
                && entry.inner
                && entry.reason
                && !entry.from_expansion
        })
}

/// The rules about one entry alone: R3 (the node), R4 (level, reason, name, style), R5 (expansion) and
/// A1 (what the node contains). The gated entries of the key adapter are exempt by exact match.
#[must_use]
pub fn entry_problems(table: &Table, package: &str, entry: &Entry) -> Vec<String> {
    if matches_gated(table, package, entry) {
        return Vec::new();
    }
    let mut problems = Vec::new();
    let mut refuse = |why: &str| problems.push(format!("{}: {why}", describe(package, entry)));
    if entry.from_expansion {
        refuse("R5: the attribute comes from a macro expansion");
    }
    if !entry.foreign_code.is_empty() {
        refuse(&format!(
            "A1: the covered node contains code that is not its own text: {}",
            entry.foreign_code.join("; ")
        ));
    }
    match entry.level.as_str() {
        "expect" => {}
        other => refuse(&format!(
            "R4: `{other}` is refused, only `expect` is admitted"
        )),
    }
    if !entry.reason {
        refuse("R4: the `expect` has no `reason = \"...\"`");
    }
    if entry.inner {
        refuse("R4: an inner attribute covers its whole container, not one node");
    }
    let Some(kind) = NodeKind::parse(&entry.kind) else {
        refuse("R7: unknown node kind");
        return problems;
    };
    match classify_lint_path(&entry.lint) {
        LintClass::Guarded(lint) if !kind.admits(lint) => refuse(&format!(
            "R3: `{}` is not a node a `{}` suppression may sit on",
            kind.name(),
            lint.name()
        )),
        LintClass::Guarded(_) => {}
        LintClass::Renamed => refuse("R4: an old or bare lint name is refused"),
        LintClass::Group => refuse("R4: a lint group is refused"),
        LintClass::Other => refuse("R7: an entry that names no guarded lint was recorded"),
    }
    problems
}

/// The per-unit judge: the entries of one compiled unit, in source order.
pub struct UnitJudge<'a> {
    table: &'a Table,
    package: String,
    spans: BTreeSet<(String, u32, String)>,
    used: BTreeSet<(String, GuardedLint, Site)>,
}

impl<'a> UnitJudge<'a> {
    /// A judge for the unit of `package`.
    #[must_use]
    pub fn new(table: &'a Table, package: &str) -> Self {
        Self {
            table,
            package: package.to_owned(),
            spans: BTreeSet::new(),
            used: BTreeSet::new(),
        }
    }

    /// Everything wrong with `entry` in this unit: [`entry_problems`], an attribute seen twice in one
    /// unit (a file loaded twice by `#[path]` or `include!`, or a macro that re-emits its input), and
    /// R1 (no row, or a site the row does not pin, or one the row pins that was already used).
    pub fn judge(&mut self, entry: &Entry) -> Vec<String> {
        let mut problems = entry_problems(self.table, &self.package, entry);
        let described = describe(&self.package, entry);
        if !self
            .spans
            .insert((entry.file.clone(), entry.start, entry.lint.clone()))
        {
            problems.push(format!(
                "{described}: E16: this attribute is already in the unit; the file is loaded twice or a macro re-emits it"
            ));
        }
        if matches_gated(self.table, &self.package, entry) {
            return problems;
        }
        let LintClass::Guarded(lint) = classify_lint_path(&entry.lint) else {
            return problems;
        };
        let Some(row) = self.table.row(&self.package, &entry.file, lint) else {
            problems.push(format!(
                "{described}: R1: no row of tools/guards/keylint/suppression-sites.txt names this file and lint"
            ));
            return problems;
        };
        let site = Site {
            owner: entry.owner.clone(),
            kind: NodeKind::parse(&entry.kind).unwrap_or(NodeKind::OtherNode),
            digest: entry.digest.clone(),
        };
        if !row.sites.contains(&site) {
            problems.push(format!(
                "{described}: R1: no pinned site of the row has this owner, node kind and digest ({})",
                near_miss(row, &site)
            ));
        } else if !self.used.insert((entry.file.clone(), lint, site)) {
            problems.push(format!(
                "{described}: R1: the pinned site is already used in this unit; a second attribute on one node is refused"
            ));
        }
        problems
    }
}

/// What differs between an observed site and the closest pinned one, to make the error actionable.
fn near_miss(row: &Row, site: &Site) -> String {
    if let Some(same_owner) = row.sites.iter().find(|pinned| pinned.owner == site.owner) {
        if same_owner.kind != site.kind {
            return format!(
                "same owner, pinned node kind is {}, found {}",
                same_owner.kind.name(),
                site.kind.name()
            );
        }
        return format!(
            "same owner and node kind, the node changed: pinned digest {}, found {}",
            same_owner.digest, site.digest
        );
    }
    format!(
        "no pinned site has the owner `{}`; found digest {}",
        site.owner, site.digest
    )
}

mod union;
pub use union::{
    deferred_packages, run_count_problems, run_count_problems_for, union_problems,
    union_problems_for,
};

#[cfg(test)]
mod tests;
