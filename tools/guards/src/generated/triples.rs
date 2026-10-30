// SPDX-License-Identifier: AGPL-3.0-only
//! The triples a block is generated for and the union of the per-triple
//! selections (condition C3 of SL-PS771H).
//!
//! An item can exist on one target only (`std::os::windows::fs`, a `cfg`
//! gated method of a dependency). The generator therefore reads the rustdoc
//! JSON of every triple of the matrix and takes the union; an entry that is
//! absent on a triple of its block carries a target tag
//! (`method a::B::c @x86_64-pc-windows-msvc`). The tag is the per-target
//! expectation: a consumer applies the entry on the triples it names and never
//! needs `allow-invalid`, which would also hide a path that stopped existing.
//! No run passes `--cfg docsrs`: that cfg would turn on docs-only code.

use super::select::{Entry, Selection};
use std::collections::{BTreeMap, BTreeSet};

/// The nine triples every product build can ship, in the order of the
/// cross-target matrix of the G1 rustdoc spike (section 7.2, the PS-777
/// matrix): the desktop triples and the web triple. The image holds `rust-std`
/// for all of them.
pub const MATRIX: [&str; 9] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "aarch64-linux-android",
    "aarch64-apple-ios",
    "wasm32-unknown-unknown",
];

/// Group names a `triples` key can use besides single triples.
const GROUPS: [(&str, &[&str]); 4] = [
    ("all", &MATRIX),
    (
        "unix",
        &[
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "aarch64-linux-android",
            "aarch64-apple-ios",
        ],
    ),
    (
        "windows",
        &["x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"],
    ),
    ("web", &["wasm32-unknown-unknown"]),
];

/// The triples named by `text`: comma-separated triples of the matrix or
/// group names (`all`, `unix`, `windows`, `web`), in matrix order, once each.
///
/// # Errors
/// If a name is unknown or the list is empty.
pub fn expand(text: &str) -> Result<Vec<String>, String> {
    let mut wanted = BTreeSet::new();
    for name in text.split(',').map(str::trim) {
        if let Some((_, members)) = GROUPS.iter().find(|(group, _)| *group == name) {
            wanted.extend(members.iter().copied());
        } else if MATRIX.contains(&name) {
            wanted.insert(name);
        } else {
            return Err(format!(
                "`{name}` is neither a triple of the matrix nor one of all, unix, windows, web"
            ));
        }
    }
    Ok(MATRIX
        .iter()
        .filter(|triple| wanted.contains(**triple))
        .map(|triple| (*triple).to_owned())
        .collect())
}

/// The part of an entry line after `kind path`: the target tag, if any.
#[must_use]
pub fn tag_of(entry: &str) -> Option<&str> {
    entry.split_once(" @").map(|(_, tag)| tag)
}

/// The entry line without its target tag.
#[must_use]
pub fn untagged(entry: &str) -> &str {
    entry.split_once(" @").map_or(entry, |(line, _)| line)
}

/// The sorted entry lines of the union of `per_triple` selections, and the
/// exclusion-list traits any of them hit. An entry present on every triple of
/// the block has no tag; any other entry is tagged with the triples it exists on.
#[must_use]
pub fn union(per_triple: &[(String, Selection)]) -> (Vec<String>, BTreeSet<String>) {
    let mut seen: BTreeMap<&Entry, Vec<&str>> = BTreeMap::new();
    let mut excluded = BTreeSet::new();
    for (triple, selection) in per_triple {
        excluded.extend(selection.excluded.iter().cloned());
        for entry in &selection.entries {
            seen.entry(entry).or_default().push(triple);
        }
    }
    let mut lines: Vec<String> = seen
        .into_iter()
        .map(|(entry, on)| {
            let line = format!("{} {}", entry.kind.name(), entry.path);
            if on.len() == per_triple.len() {
                line
            } else {
                format!("{line} @{}", on.join(","))
            }
        })
        .collect();
    lines.sort();
    (lines, excluded)
}

#[cfg(test)]
mod tests;
