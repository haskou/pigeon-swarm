// SPDX-License-Identifier: AGPL-3.0-only
//! Regenerate-and-compare: rebuilds every generated table of the ban list from
//! the rustdoc JSON of the pinned nightly and returns the new list text. The
//! guard (`check`) fails when it differs from the committed text; `write`
//! commits it. Everything is read from the directories the caller names, which
//! `tools/guards/clippy-sets.sh` fills from a snapshot (condition C9).
//!
//! The stores are `<stores>/<member>/<triple>/`, one per `cargo doc` run of
//! the matrix (condition C3); `std` blocks read the sysroot JSON.

use super::block::{Block, Closure, Generated, SelectorKind, Spec, Table, checksum};
use super::corpus::Corpus;
use super::dependents;
use super::error::GenError;
use super::exclusions::{Row, exclusion_reason, unused_rows};
use super::parse::{Segment, split};
use super::platform;
use super::readers::Reading;
use super::rustdoc::FORMAT_VERSION;
use super::select::{Scope, Selection, Selector, Version};
use super::stable::{channel, closure_lines};
use super::stamp::{self, Stamp};
use super::triples;
use crate::closure::Graph;
use crate::lockfile;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod open;
use open::{Corpora, Folders, corpus};

/// What a regeneration reads.
pub struct Inputs<'a> {
    /// The current text of `tools/guards/clippy-bans.toml`.
    pub list: &'a str,
    /// The text of `Cargo.lock`.
    pub lock: &'a str,
    /// The text of `rust-toolchain.toml`.
    pub toolchain: &'a str,
    /// The nightly date the JSON came from.
    pub nightly: &'a str,
    /// The folder with the stores, `<stores>/<member>/<triple>/`.
    pub stores: &'a Path,
    /// The folder with `std.json`, `core.json` and `alloc.json`.
    pub sysroot: &'a Path,
    /// The readers store, `<readers>/<triple>/` (see [`super::readers`]), if
    /// the run documented one.
    pub readers: Option<&'a Path>,
    /// `cargo metadata --format-version 1 --locked --offline --filter-platform
    /// <triple>` for each triple of the matrix: what a build for it resolves.
    pub triple_metadata: &'a BTreeMap<String, String>,
    /// The output of `cargo metadata --format-version 1 --locked --offline`.
    pub metadata: &'a str,
    /// The generator files, as [`stamp::tool_files`] returns them.
    pub tool_files: &'a [(String, Vec<u8>)],
    /// The traits whose impls become no entry; production passes
    /// [`super::exclusions::EXCLUDED_TRAITS`]. A row that no block hits stops the run.
    pub exclusions: &'a [Row],
    /// `Trait::method` of the trait impls a `returning` block reads as returning
    /// its type only through `Self` or an associated type (see
    /// [`super::exclusions::INDIRECT_RETURNS`]). A row that no block hits stops the
    /// run, and so does a hit that has no row.
    pub indirect: &'a [Row],
}

fn malformed(spec: &Spec, message: impl std::fmt::Display) -> GenError {
    GenError::malformed(format!("block `{}`: {message}", spec.id))
}

/// The selection of `spec` in the corpus of one triple, with the features of
/// the unit it came from.
fn select_in(
    spec: &Spec,
    corpus: &Corpus,
    bound: Version,
    rows: (&[Row], &[Row]),
    scope: &Scope,
) -> Result<(Selection, String), GenError> {
    let (exclusions, indirect) = rows;
    let version = if spec.package == "std" {
        ""
    } else {
        &spec.version
    };
    let index = corpus.find(&spec.package, version)?;
    let doc = corpus.doc(index)?;
    if !corpus.is_sysroot(index) && doc.version != spec.version {
        return Err(malformed(
            spec,
            format!(
                "the JSON of `{}` says version {} but the spec says {}",
                spec.package, doc.version, spec.version
            ),
        ));
    }
    let item: Vec<String> = spec.item.split("::").map(str::to_owned).collect();
    if item.first().map(|first| first.replace('-', "_")) != Some(doc.crate_name.clone()) {
        return Err(malformed(
            spec,
            format!(
                "`{}` does not start with the crate `{}`",
                spec.item, doc.crate_name
            ),
        ));
    }
    let selector = Selector {
        corpus,
        bound,
        exclusions,
    };
    let selection = match (spec.selector, spec.selector.depth()) {
        (SelectorKind::Returning, _) => selector.returning(index, &item, scope),
        (SelectorKind::TakingBound, _) => selector.taking_bound(index, &item, scope),
        (_, None) => selector.methods_of(index, &item),
        (_, Some(depth)) => selector.module_surface(index, &item, depth),
    }
    .map_err(|error| malformed(spec, error))?;
    let mut selection = selection;
    let unreviewed: Vec<String> = selection
        .indirect
        .iter()
        .filter(|item| exclusion_reason(indirect, item).is_none())
        .cloned()
        .collect();
    if !unreviewed.is_empty() {
        return Err(malformed(
            spec,
            format!(
                "{} functions match, but no clippy path can name them (a method of a trait impl that reaches the type only through the impl's `Self` or an associated type, or a generator bound the trait item does not have: a ban on the trait item would reach every implementor; or an owner no path names), and they have no reviewed row in INDIRECT_RETURNS (tools/guards/src/generated/exclusions.rs): review each and add a row with the reason:\n{}",
                unreviewed.len(),
                unreviewed.join("\n")
            ),
        ));
    }
    selection
        .excluded
        .extend(std::mem::take(&mut selection.indirect));
    let features = corpus
        .unit(index)
        .map_or_else(|| "sysroot".to_owned(), |unit| unit.features.clone());
    Ok((selection, features))
}

/// Feature sets of the triples as one text: the set itself when all agree.
fn feature_text(per_triple: &[(String, String)]) -> String {
    let mut by_features: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (triple, features) in per_triple {
        by_features.entry(features).or_default().push(triple);
    }
    if by_features.len() == 1 {
        return per_triple[0].1.clone();
    }
    by_features
        .into_iter()
        .map(|(features, on)| format!("{features} [{}]", on.join(",")))
        .collect::<Vec<_>>()
        .join("; ")
}

fn generate(
    block: &Block,
    closures: &BTreeMap<&str, &Closure>,
    corpora: &mut Corpora,
    inputs: &Inputs<'_>,
    bound: Version,
) -> Result<(Block, BTreeSet<String>), GenError> {
    let spec = &block.spec;
    let wanted = triples::expand(&spec.triples).map_err(|problem| malformed(spec, problem))?;
    let closure: Option<&Closure> = if spec.member == "none" {
        None
    } else {
        let closure = closures.get(spec.member.as_str()).ok_or_else(|| {
            malformed(
                spec,
                format!(
                    "member `{}` has no [[generated-closure]] table",
                    spec.member
                ),
            )
        })?;
        let built = triples::expand(closure.triples.as_deref().unwrap_or("all"))
            .map_err(|problem| malformed(spec, problem))?;
        if let Some(missing) = wanted.iter().find(|triple| !built.contains(triple)) {
            return Err(malformed(
                spec,
                format!(
                    "`{missing}` is not a triple the closure of `{}` is documented for",
                    spec.member
                ),
            ));
        }
        Some(closure)
    };
    let folders = Folders {
        stores: inputs.stores,
        readers: inputs.readers,
        sysroot: inputs.sysroot,
    };
    let scope = Scope::from_lines(
        closure
            .and_then(|found| found.crates.as_deref())
            .unwrap_or_default(),
    );
    let mut selections = Vec::new();
    let mut features = Vec::new();
    for triple in &wanted {
        let corpus = corpus(corpora, &folders, &spec.member, closure, triple)?;
        let (selection, unit_features) = select_in(
            spec,
            corpus,
            bound,
            (inputs.exclusions, inputs.indirect),
            &scope,
        )?;
        // The one sysroot document shows every platform: keep what exists on this triple.
        let selection = if spec.member == "none" {
            selection
                .restrict_to(triple)
                .map_err(|problem| malformed(spec, problem))?
        } else {
            selection
        };
        selections.push((triple.clone(), selection));
        features.push((triple.clone(), unit_features));
    }
    let (paths, hit) = triples::union(&selections);
    let excluded: Vec<&str> = hit.iter().map(String::as_str).collect();
    let first = wanted
        .first()
        .ok_or_else(|| malformed(spec, "the block names no triple"))?;
    let unsourced = unsourced_for(
        spec,
        corpus(corpora, &folders, &spec.member, closure, first)?,
        &wanted,
    )?;
    let generated_block = Block {
        line: block.line,
        spec: spec.clone(),
        generated: Some(Generated {
            features: feature_text(&features),
            triples: wanted.join(","),
            nightly: inputs.nightly.to_owned(),
            format_version: FORMAT_VERSION,
            excluded: if excluded.is_empty() {
                "none".to_owned()
            } else {
                excluded.join(", ")
            },
            unsourced,
            entries: paths.len() as u64,
            checksum: checksum(&paths),
            paths,
        }),
    };
    Ok((generated_block, hit))
}

/// The `unsourced` key: for a `std` block (also one that reads a member closure,
/// whose `std` functions come from the same sysroot JSON) the platform modules
/// of `wanted` the sysroot JSON does not show; `none` for a package block,
/// whose documents are built per triple.
fn unsourced_for(spec: &Spec, corpus: &Corpus, wanted: &[String]) -> Result<String, GenError> {
    if spec.package != "std" {
        return Ok("none".to_owned());
    }
    let doc = corpus.doc(corpus.find(&spec.package, "")?)?;
    let has_module = |module: &str| {
        let path: Vec<String> = module.split("::").map(str::to_owned).collect();
        doc.names().by_path.contains_key(&path)
    };
    platform::shown_matches(has_module).map_err(|problem| malformed(spec, problem))?;
    platform::unsourced(wanted, has_module).map_err(|problem| malformed(spec, problem))
}

fn regenerate_closure(
    closure: &Closure,
    graph: &Graph<'_>,
    reading: &Reading,
) -> Result<Closure, GenError> {
    let crates = closure_lines(graph, closure).map_err(GenError::malformed)?;
    let from_readers = closure.store.as_deref() == Some("readers");
    // A closure of a workspace member has no dependents to read: its own
    // crates are what the selectors read.
    let dependents = if from_readers {
        Vec::new()
    } else {
        dependents::of_package(graph, closure).map_err(GenError::malformed)?
    };
    let candidates: Vec<String> = if from_readers {
        crates
            .iter()
            .filter(|line| !line.ends_with(" path"))
            .cloned()
            .collect()
    } else {
        dependents.clone()
    };
    let built = triples::expand(closure.triples.as_deref().unwrap_or("all"))
        .map_err(GenError::malformed)?;
    Ok(Closure {
        unread: Some(reading.unread(&candidates, &built)),
        crates: Some(crates),
        dependents: Some(dependents),
        ..closure.clone()
    })
}

fn regenerate_stamp(
    stamp_table: &Stamp,
    closures: &BTreeMap<&str, &Closure>,
    graph: &Graph<'_>,
    inputs: &Inputs<'_>,
    reading: &Reading,
    toolchain: &str,
) -> Result<Stamp, GenError> {
    let read: BTreeSet<&String> = closures
        .values()
        .filter_map(|closure| closure.crates.as_ref())
        .flatten()
        .collect();
    let crates_read: Vec<String> = read.into_iter().cloned().collect();
    let std_dependents = dependents::of_std(graph);
    let matrix: Vec<String> = triples::MATRIX
        .iter()
        .map(|&triple| triple.to_owned())
        .collect();
    let fields = stamp::compute(&stamp::Inputs {
        crates_read: &crates_read,
        std_unread: &reading.unread(&std_dependents, &matrix),
        std_dependents: &std_dependents,
        toolchain,
        nightly: inputs.nightly,
        tool_files: inputs.tool_files,
        metadata: inputs.metadata,
    })
    .map_err(GenError::malformed)?;
    Ok(Stamp {
        line: stamp_table.line,
        fields: Some(fields),
    })
}

/// The list text with every generated table rebuilt.
///
/// # Errors
/// If a table does not read, a selector fails, or a document is missing or
/// does not match the spec. Nothing is skipped.
pub fn regenerate(inputs: &Inputs<'_>) -> Result<String, GenError> {
    let (_, segments) = split(inputs.list).map_err(|problem| {
        GenError::malformed(format!(
            "clippy-bans.toml:{}: {}",
            problem.line, problem.reason
        ))
    })?;
    let channel = channel(inputs.toolchain).map_err(GenError::malformed)?;
    let bound = Version::parse(&channel)?;
    let packages = lockfile::packages(inputs.lock).map_err(|problem| {
        GenError::malformed(format!("Cargo.lock:{}: {}", problem.line, problem.reason))
    })?;
    let graph = Graph::build(Path::new("Cargo.lock"), &packages, &[])
        .map_err(|error| GenError::malformed(error.to_string()))?;
    let reading = Reading::load(inputs.readers, inputs.triple_metadata)?;
    let closures: Vec<Closure> = segments
        .iter()
        .filter_map(|segment| match &segment.table {
            Table::Closure(closure) => Some(regenerate_closure(closure, &graph, &reading)),
            _ => None,
        })
        .collect::<Result<_, _>>()?;
    let by_member: BTreeMap<&str, &Closure> = closures
        .iter()
        .map(|closure| (closure.member.as_str(), closure))
        .collect();
    let mut corpora = Corpora::new();
    let mut lines: Vec<String> = inputs.list.lines().map(str::to_owned).collect();
    let mut hit = BTreeSet::new();
    for Segment { start, end, table } in segments.into_iter().rev() {
        let rebuilt = match &table {
            Table::Block(block) => {
                let (rebuilt, excluded) = generate(block, &by_member, &mut corpora, inputs, bound)?;
                hit.extend(excluded);
                rebuilt.render()
            }
            Table::Closure(closure) => by_member[closure.member.as_str()].render(),
            Table::Stamp(old) => {
                regenerate_stamp(old, &by_member, &graph, inputs, &reading, &channel)?.render()
            }
        };
        let replacement: Vec<String> = rebuilt.lines().map(str::to_owned).collect();
        lines.splice(start..end, replacement);
    }
    let rows = [inputs.exclusions, inputs.indirect].concat();
    let unused = unused_rows(&rows, &hit);
    if !unused.is_empty() {
        return Err(GenError::malformed(format!(
            "exclusion or indirect-return row(s) hit by no block: {}. A row that names nothing excuses nothing (the path may be spelled as std 1.99 does not print it): fix the path or remove the row in tools/guards/src/generated/exclusions.rs",
            unused.join(", ")
        )));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    Ok(text)
}

/// The ids of the tables whose rebuilt text differs from the committed one,
/// and whether anything outside the tables moved.
#[must_use]
pub fn differences(committed: &str, regenerated: &str) -> Vec<String> {
    let old = split(committed)
        .map(|(_, segments)| segments)
        .unwrap_or_default();
    let new = split(regenerated)
        .map(|(_, segments)| segments)
        .unwrap_or_default();
    let name = |segment: &Segment| match &segment.table {
        Table::Block(block) => format!("block `{}`", block.spec.id),
        Table::Closure(closure) => format!("closure of `{}`", closure.member),
        Table::Stamp(_) => "the inputs stamp".to_owned(),
    };
    let text = |text: &str, segment: &Segment| {
        text.lines()
            .skip(segment.start)
            .take(segment.end - segment.start)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut found = Vec::new();
    for (before, after) in old.iter().zip(&new) {
        if text(committed, before) != text(regenerated, after) {
            found.push(name(before));
        }
    }
    if old.len() != new.len() {
        found.push("the number of tables".to_owned());
    }
    if found.is_empty() && committed != regenerated {
        found.push("text outside the generated tables".to_owned());
    }
    found
}
