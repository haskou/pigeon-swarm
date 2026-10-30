// SPDX-License-Identifier: AGPL-3.0-only
//! The `[[generated]]` and `[[generated-closure]]` tables of
//! `tools/guards/clippy-bans.toml`: model, strict reader and the one canonical
//! rendering that the regenerate-and-compare guard compares byte for byte.
//!
//! A table holds hand-written *spec* keys and generator-written keys. The
//! generator rewrites the second kind from the spec; nothing else is accepted
//! (an unknown key, a duplicate, a comment inside a table or a half-generated
//! table is an error, never skipped).

use super::select::{Depth, EntryKind};
pub use super::stamp::Stamp;

/// Which selector produces the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorKind {
    /// Every method of the type or trait at `item`.
    MethodsOf,
    /// The functions defined in the module at `item`.
    ModuleFunctions,
    /// Functions, types, their methods and traits of the module at `item`.
    ModuleItems,
    /// As `ModuleItems`, and all submodules.
    ModuleSurface,
    /// Every function of a member's locked closure that returns the type at
    /// `item` (PS-793).
    Returning,
    /// Every function of a member's locked closure that takes a parameter
    /// bounded by the trait at `item` or by one of its subtraits (PS-793).
    TakingBound,
}

impl SelectorKind {
    pub(super) const ALL: [(&'static str, SelectorKind); 6] = [
        ("methods-of", SelectorKind::MethodsOf),
        ("module-functions", SelectorKind::ModuleFunctions),
        ("module-items", SelectorKind::ModuleItems),
        ("module-surface", SelectorKind::ModuleSurface),
        ("returning", SelectorKind::Returning),
        ("taking-bound", SelectorKind::TakingBound),
    ];

    /// The depth of a module selector, `None` for the other selectors.
    #[must_use]
    pub fn depth(self) -> Option<Depth> {
        match self {
            SelectorKind::MethodsOf | SelectorKind::Returning | SelectorKind::TakingBound => None,
            SelectorKind::ModuleFunctions => Some(Depth::Functions),
            SelectorKind::ModuleItems => Some(Depth::Items),
            SelectorKind::ModuleSurface => Some(Depth::Recursive),
        }
    }

    /// Whether the selector reads the signatures of a whole member closure
    /// (`returning`, `taking-bound`) instead of one item.
    #[must_use]
    pub fn reads_closure(self) -> bool {
        matches!(self, SelectorKind::Returning | SelectorKind::TakingBound)
    }

    /// The word of the `selector` key.
    #[must_use]
    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(_, kind)| *kind == self)
            .map_or("", |(name, _)| name)
    }
}

/// Whether the block's entries reach the members' `clippy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    /// Staged: generated and checked, banning nothing yet. Never counted as
    /// coverage (condition C8).
    None,
    /// Every member whose closure holds the package, like a `[[ban]]`.
    All,
}

impl Applies {
    /// The word of the `applies-to` key.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Applies::None => "none",
            Applies::All => "all",
        }
    }
}

/// The hand-written keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// Unique name.
    pub id: String,
    /// The selector.
    pub selector: SelectorKind,
    /// A public path (`digest::Digest`, `std::fs`).
    pub item: String,
    /// The Cargo package of `item`, or `std`.
    pub package: String,
    /// The exact version of the package; the toolchain for `std`.
    pub version: String,
    /// The member whose `cargo doc` run reads it, or `none` for `std`.
    pub member: String,
    /// The triples the entries are about (`all`, a group or a comma list of
    /// the matrix); see [`super::triples`].
    pub triples: String,
    /// Staged or applied.
    pub applies: Applies,
    /// The card that applies (or applied) the block.
    pub consumer: String,
    /// What clippy prints.
    pub reason: String,
    /// The ADR, review or spike behind it.
    pub source: String,
}

/// The generator-written keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    /// The resolved features of the defining crate's unit.
    pub features: String,
    /// The triples of the matrix the block was generated for, expanded.
    pub triples: String,
    /// The nightly date the JSON came from.
    pub nightly: String,
    /// The rustdoc JSON `format_version`.
    pub format_version: u64,
    /// Exclusion-list traits some impl hit.
    pub excluded: String,
    /// The platform modules of `std::os` the triples of the block need and the
    /// sysroot JSON does not show (`none` when all are there, and always for a
    /// package block): their extension traits were not read (SL-R-PS771 item 4).
    pub unsourced: String,
    /// `paths.len()`.
    pub entries: u64,
    /// Checksum of the entries.
    pub checksum: String,
    /// `kind path` per entry, sorted.
    pub paths: Vec<String>,
}

/// One `[[generated]]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// 1-based line of the header.
    pub line: usize,
    /// Hand-written part.
    pub spec: Spec,
    /// Generated part; `None` before the first regeneration.
    pub generated: Option<Generated>,
}

/// One `[[generated-closure]]` table: a member's locked closure at generation
/// time (condition C1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closure {
    /// 1-based line of the header.
    pub line: usize,
    /// The label of the documentation crate; a block's `member` names it.
    pub member: String,
    /// The package the documentation crate depends on, alone: its documents are
    /// built from a scratch crate with the features cargo resolved for the
    /// package in the whole workspace, not from a member's closure (a member
    /// leaves out the features other members switch on, and a closure that
    /// holds C-built dependencies does not cross-compile in the image).
    pub docs_package: String,
    /// The exact version of `docs_package`.
    pub docs_version: String,
    /// Features of the package on top of the resolved ones (a comma list).
    pub extra_features: Option<String>,
    /// The triples `cargo doc` runs for (`all` by default).
    pub triples: Option<String>,
    /// Why the member is not documented for every triple of the matrix.
    pub triples_reason: Option<String>,
    /// `name version source` per locked package of the closure.
    pub crates: Option<Vec<String>>,
    /// `name version source` per locked registry or git crate whose closure holds the
    /// documentation package: by the orphan rule only such a crate can add a
    /// method of a foreign trait to a type of the package (SL-R-PS771 item 2).
    pub dependents: Option<Vec<String>>,
    /// Where the documents come from: `None` for the scratch crate of the
    /// package, `readers` for a workspace member whose closure is read from
    /// the readers store (PS-793).
    pub store: Option<String>,
    /// The crates of `dependents` (of `crates`, for a closure of a member)
    /// that no document of the readers store holds on a triple of the table
    /// where cargo builds them: their impls and signatures are unread. Written
    /// by the generator; empty when every one was read.
    pub unread: Option<Vec<String>>,
}

/// A table of the file, with the lines it spans (0-based, end exclusive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Table {
    /// A `[[generated]]` table.
    Block(Box<Block>),
    /// A `[[generated-closure]]` table.
    Closure(Closure),
    /// The `[[generated-stamp]]` table (condition C2).
    Stamp(Stamp),
}

/// SHA-256 over the entry lines, `sha256:<hex>`: catches an edit of the entries
/// on the stable side. The holder of a block is still the regeneration: this
/// value is not keyed, so someone who rewrites the entries can recompute it.
#[must_use]
pub fn checksum(paths: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(paths.join("\n").as_bytes());
    format!("sha256:{digest:x}")
}

/// `kind path` for an entry.
#[must_use]
pub fn entry_line(kind: EntryKind, path: &str) -> String {
    format!("{} {path}", kind.name())
}

fn quoted(key: &str, value: &str) -> String {
    format!("{key} = \"{value}\"\n")
}

/// One array line of a table.
fn array_line(text: &mut String, entry: &str) {
    text.push_str("    \"");
    text.push_str(entry);
    text.push_str("\",\n");
}

impl Block {
    /// The canonical text of the table, ending in a newline.
    #[must_use]
    pub fn render(&self) -> String {
        let spec = &self.spec;
        let mut text = String::from("[[generated]]\n");
        text += &quoted("id", &spec.id);
        text += &quoted("selector", spec.selector.name());
        text += &quoted("item", &spec.item);
        text += &quoted("package", &spec.package);
        text += &quoted("version", &spec.version);
        text += &quoted("member", &spec.member);
        text += &quoted("triples", &spec.triples);
        text += &quoted("applies-to", spec.applies.key());
        text += &quoted("consumer", &spec.consumer);
        text += &quoted("reason", &spec.reason);
        text += &quoted("source", &spec.source);
        if let Some(generated) = &self.generated {
            text += &quoted("features", &generated.features);
            text += &quoted("generated-triples", &generated.triples);
            text += &quoted("nightly", &generated.nightly);
            text.push_str("format-version = ");
            text.push_str(&generated.format_version.to_string());
            text.push('\n');
            text += &quoted("excluded", &generated.excluded);
            text += &quoted("unsourced", &generated.unsourced);
            text.push_str("entries = ");
            text.push_str(&generated.entries.to_string());
            text.push('\n');
            text += &quoted("checksum", &generated.checksum);
            text += "paths = [\n";
            for path in &generated.paths {
                array_line(&mut text, path);
            }
            text += "]\n";
        }
        text
    }
}

impl Closure {
    /// The canonical text of the table, ending in a newline.
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = String::from("[[generated-closure]]\n");
        text += &quoted("member", &self.member);
        text += &quoted("docs-package", &self.docs_package);
        text += &quoted("docs-version", &self.docs_version);
        if let Some(extra) = &self.extra_features {
            text += &quoted("extra-features", extra);
        }
        if let Some(triples) = &self.triples {
            text += &quoted("triples", triples);
        }
        if let Some(reason) = &self.triples_reason {
            text += &quoted("triples-reason", reason);
        }
        if let Some(store) = &self.store {
            text += &quoted("store", store);
        }
        for (key, list) in [
            ("crates", &self.crates),
            ("dependents", &self.dependents),
            ("unread", &self.unread),
        ] {
            if let Some(entries) = list {
                text += key;
                text += " = [\n";
                for entry in entries {
                    array_line(&mut text, entry);
                }
                text += "]\n";
            }
        }
        text
    }
}

#[cfg(test)]
mod tests;
