// SPDX-License-Identifier: AGPL-3.0-only
//! The inputs stamp of the generated tables (condition C2 of SL-PS771H).
//!
//! A regeneration writes the stamp: the locked crates it read, the features
//! cargo resolved for each, the stability bound (the channel of
//! `rust-toolchain.toml`), the nightly date, the rustdoc `format_version` and a
//! sha-256 of the generator, the wrapper and the script. `just guards` has no
//! nightly, so it recomputes every one of those from the committed files (the
//! features with `cargo metadata --locked --offline`) and fails on a mismatch:
//! a feature, a lock entry, a toolchain or a generator change cannot go
//! unread, and a hand edit of the stamp fails because the recomputation does
//! not match it.

use super::block::Table;
use super::rustdoc::FORMAT_VERSION;
use super::stable::{channel, closure_lines, nightly_pin};
use crate::clippybans::LIST_PATH;
use crate::closure::Graph;
use std::collections::BTreeSet;
use std::fmt::Write;

/// The stamp table of the list. `fields` is `None` before the first
/// regeneration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    /// 1-based line of the header.
    pub line: usize,
    /// The recorded values.
    pub fields: Option<Fields>,
}

/// The recorded values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields {
    /// The channel of `rust-toolchain.toml`: the stability bound of the std blocks.
    pub toolchain: String,
    /// The nightly date the JSON came from.
    pub nightly: String,
    /// The rustdoc JSON `format_version`.
    pub format_version: u64,
    /// `sha256:<hex>` of the generator, the wrapper and the script.
    pub tool_sha: String,
    /// `<count> sha256:<hex>` of the lock entries of every crate read.
    pub locked: String,
    /// `<count> sha256:<hex>` of the locked registry and git crates: the
    /// crates that could add a method to a `std` type, none of them read.
    pub std_dependents: String,
    /// The locked registry and git crates of `std-dependents` that no
    /// document of the readers store holds on a triple where cargo builds them
    /// (see [`super::block::Closure::unread`]): their extension traits for a
    /// `std` type are unread. Written by the generator.
    pub std_unread: Vec<String>,
    /// `name version: feature,feature` for every crate read, sorted.
    pub features: Vec<String>,
}

/// What a stamp is computed from.
pub struct Inputs<'a> {
    /// The lock entries (`name version source`) of every crate read, sorted.
    pub crates_read: &'a [String],
    /// The lock entries of every crate a `std` type could get a method from
    /// (see [`super::dependents::of_std`]), sorted.
    pub std_dependents: &'a [String],
    /// The ones of them the generator did not read (see [`Fields::std_unread`]).
    pub std_unread: &'a [String],
    /// The channel of `rust-toolchain.toml`.
    pub toolchain: &'a str,
    /// The nightly date.
    pub nightly: &'a str,
    /// The files of the generator, as [`tool_files`] returns them.
    pub tool_files: &'a [(String, Vec<u8>)],
    /// The output of `cargo metadata --format-version 1 --locked --offline`.
    pub metadata: &'a str,
}

fn quoted(key: &str, value: &str) -> String {
    format!("{key} = \"{value}\"\n")
}

impl Stamp {
    /// The canonical text of the table, ending in a newline.
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = String::from("[[generated-stamp]]\n");
        let Some(fields) = &self.fields else {
            return text;
        };
        text += &quoted("toolchain", &fields.toolchain);
        text += &quoted("nightly", &fields.nightly);
        let _ = writeln!(text, "format-version = {}", fields.format_version);
        text += &quoted("tool-sha", &fields.tool_sha);
        text += &quoted("locked", &fields.locked);
        text += &quoted("std-dependents", &fields.std_dependents);
        text += "std-unread = [\n";
        for entry in &fields.std_unread {
            let _ = writeln!(text, "    \"{entry}\",");
        }
        text += "]\n";
        text += "features = [\n";
        for entry in &fields.features {
            let _ = writeln!(text, "    \"{entry}\",");
        }
        text += "]\n";
        text
    }
}

/// The values for `inputs`.
///
/// # Errors
/// If the metadata does not read or lacks a crate that was read.
pub fn compute(inputs: &Inputs<'_>) -> Result<Fields, String> {
    Ok(Fields {
        toolchain: inputs.toolchain.to_owned(),
        nightly: inputs.nightly.to_owned(),
        format_version: FORMAT_VERSION,
        tool_sha: tool_sha(inputs.tool_files)?,
        locked: locked_digest(inputs.crates_read)?,
        std_dependents: locked_digest(inputs.std_dependents)?,
        std_unread: inputs.std_unread.to_vec(),
        features: features(inputs.metadata, inputs.crates_read)?,
    })
}

/// The messages for every field of `recorded` that differs from `fresh`.
#[must_use]
pub fn problems(recorded: &Fields, fresh: &Fields) -> Vec<String> {
    let mut found = Vec::new();
    let mut compare = |name: &str, old: &str, new: &str, hint: &str| {
        if old != new {
            found.push(format!(
                "the inputs stamp says {name} = `{old}` but it is `{new}` now: {hint}"
            ));
        }
    };
    compare(
        "toolchain",
        &recorded.toolchain,
        &fresh.toolchain,
        "the stability bound of the std blocks moved; regenerate",
    );
    compare(
        "nightly",
        &recorded.nightly,
        &fresh.nightly,
        "tools/refactor/Dockerfile pins another nightly; regenerate",
    );
    compare(
        "format-version",
        &recorded.format_version.to_string(),
        &fresh.format_version.to_string(),
        "the reader expects another rustdoc JSON format; regenerate",
    );
    compare(
        "tool-sha",
        &recorded.tool_sha,
        &fresh.tool_sha,
        "the generator, the wrapper or the script changed; regenerate",
    );
    compare(
        "locked",
        &recorded.locked,
        &fresh.locked,
        "the lock entries of the crates read changed; regenerate",
    );
    compare(
        "std-dependents",
        &recorded.std_dependents,
        &fresh.std_dependents,
        "the crates that could add a method to a std type changed; regenerate",
    );
    let old: BTreeSet<&String> = recorded.features.iter().collect();
    let new: BTreeSet<&String> = fresh.features.iter().collect();
    for line in new.difference(&old) {
        found.push(format!("resolved features `{line}` are not in the stamp: a feature changed without regeneration"));
    }
    for line in old.difference(&new) {
        found.push(format!(
            "the stamp records `{line}`, which cargo does not resolve now: regenerate"
        ));
    }
    found
}

/// The files and tool outputs the stable-side check recomputes the stamp from.
pub struct Sources<'a> {
    /// `rust-toolchain.toml`.
    pub toolchain: &'a str,
    /// `tools/refactor/Dockerfile`.
    pub dockerfile: &'a str,
    /// [`tool_files`] of the workspace, or why they could not be read.
    pub tool_files: Result<Vec<(String, Vec<u8>)>, String>,
    /// [`resolved_metadata`] of the workspace, or why cargo failed.
    pub metadata: Result<String, String>,
}

pub use read::{
    features, locked_digest, resolved_metadata, resolved_metadata_for, tool_files, tool_sha,
};

/// The stable-side check of the stamp: recompute every field from the
/// committed files and report each that differs. One stamp table is required
/// whenever the list has generated tables.
pub(crate) fn check(tables: &[Table], graph: &Graph<'_>, sources: &Sources<'_>) -> Vec<String> {
    let stamps: Vec<&Stamp> = tables
        .iter()
        .filter_map(|table| {
            if let Table::Stamp(stamp) = table {
                Some(stamp)
            } else {
                None
            }
        })
        .collect();
    let Some(stamp) = stamps.first().filter(|_| stamps.len() == 1) else {
        return vec![format!(
            "{LIST_PATH}: the list needs exactly one [[generated-stamp]] table (found {}): without it nothing pins the features, the generator and the toolchain a regeneration read",
            stamps.len()
        )];
    };
    let label = format!("{LIST_PATH}:{}", stamp.line);
    let Some(recorded) = &stamp.fields else {
        return vec![format!(
            "{label}: the stamp is not generated; run just clippy-sets-regenerate"
        )];
    };
    let mut crates_read = BTreeSet::new();
    for table in tables {
        if let Table::Closure(closure) = table {
            crates_read.extend(closure_lines(graph, closure).unwrap_or_default());
        }
    }
    let crates_read: Vec<String> = crates_read.into_iter().collect();
    let std_dependents = super::dependents::of_std(graph);
    let (Ok(tool_files), Ok(metadata)) = (&sources.tool_files, &sources.metadata) else {
        let reasons: Vec<&String> = [
            sources.tool_files.as_ref().err(),
            sources.metadata.as_ref().err(),
        ]
        .into_iter()
        .flatten()
        .collect();
        return vec![format!(
            "{label}: the stamp cannot be recomputed: {reasons:?}"
        )];
    };
    let fresh = channel(sources.toolchain).and_then(|toolchain| {
        let nightly = nightly_pin(sources.dockerfile)?;
        compute(&Inputs {
            crates_read: &crates_read,
            std_dependents: &std_dependents,
            std_unread: &recorded.std_unread,
            toolchain: &toolchain,
            nightly: &nightly,
            tool_files,
            metadata,
        })
    });
    match fresh {
        Ok(fresh) => {
            let mut found = problems(recorded, &fresh);
            // What was not read can only be one of the crates that could add a
            // method to a std type; the rest of the list is the generator's.
            for line in recorded
                .std_unread
                .iter()
                .filter(|line| !std_dependents.contains(line))
            {
                found.push(format!(
                    "`std-unread` lists `{line}`, which is not a locked registry or git crate: regenerate"
                ));
            }
            found
                .into_iter()
                .map(|message| format!("{label}: {message}"))
                .collect()
        }
        Err(reason) => vec![format!("{label}: the stamp cannot be recomputed: {reason}")],
    }
}

mod read;
#[cfg(test)]
mod tests;
