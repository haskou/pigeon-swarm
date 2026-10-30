// SPDX-License-Identifier: AGPL-3.0-only
//! The per-block part of the stable rule: what one `[[generated]]` table
//! must say about itself (consumer card, checksum, nightly, sorted unique
//! entries, target tags). What needs the lock or the other tables is in
//! [`super`].

use super::super::block::{Applies, Block, Generated, checksum};
use super::super::platform;
use super::super::rustdoc::FORMAT_VERSION;
use super::super::triples;
use super::{Files, at, channel};
use std::collections::BTreeSet;

fn entry_problem(entry: &str) -> Option<String> {
    let (kind, path) = triples::untagged(entry).split_once(' ')?;
    let known = ["function", "method", "trait-method", "type"].contains(&kind);
    let segments: Vec<&str> = path.split("::").collect();
    let plain = segments.len() >= 2
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .chars()
                    .all(|k| k.is_ascii_alphanumeric() || k == '_')
        });
    (known && plain)
        .then_some(())
        .map_or_else(|| Some(format!("`{entry}`")), |()| None)
}

pub(super) fn block_problems(
    block: &Block,
    files: &Files<'_>,
    nightly: &str,
    out: &mut Vec<String>,
) {
    let spec = &block.spec;
    let label = format!("{}: block `{}`", at(block.line), spec.id);
    if !spec
        .consumer
        .strip_prefix("PS-")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|k| k.is_ascii_digit()))
    {
        out.push(format!(
            "{label}: `consumer = \"{}\"` is not a card id (PS-<number>)",
            spec.consumer
        ));
    }
    let reads_sysroot_only = spec.package == "std" && !spec.selector.reads_closure();
    if reads_sysroot_only != (spec.member == "none") {
        out.push(format!(
            "{label}: `member = \"none\"` belongs to the `std` blocks that read the sysroot only (a `returning` or `taking-bound` block names the closure table of a member)"
        ));
    }
    let Some(generated) = &block.generated else {
        out.push(format!(
            "{label}: not generated yet; run just clippy-sets-regenerate"
        ));
        return;
    };
    if generated.paths.len() as u64 != generated.entries
        || checksum(&generated.paths) != generated.checksum
    {
        out.push(format!("{label}: the entries do not match `entries`/`checksum`: a line was edited by hand; run just clippy-sets-regenerate and review the diff"));
    }
    if generated.format_version != FORMAT_VERSION {
        out.push(format!(
            "{label}: format-version {} is not {FORMAT_VERSION}",
            generated.format_version
        ));
    }
    if generated.nightly != nightly {
        out.push(format!("{label}: generated on nightly {}, but tools/refactor/Dockerfile pins {nightly}; regenerate", generated.nightly));
    }
    if spec.package == "std" && spec.version != channel(files.toolchain).unwrap_or_default() {
        out.push(format!("{label}: std version `{}` is not the channel of rust-toolchain.toml (the stability bound); regenerate", spec.version));
    }
    let sorted: BTreeSet<&String> = generated.paths.iter().collect();
    if sorted.len() != generated.paths.len()
        || !generated.paths.windows(2).all(|pair| pair[0] < pair[1])
    {
        out.push(format!("{label}: entries are not sorted and unique"));
    }
    for entry in &generated.paths {
        if let Some(bad) = entry_problem(entry) {
            out.push(format!("{label}: malformed entry {bad}"));
        }
    }
    triple_problems(block, generated, &label, out);
    if let Err(problem) = platform::check_unsourced(
        &spec.package,
        &generated.unsourced,
        &triples::expand(&spec.triples).unwrap_or_default(),
    ) {
        out.push(format!("{label}: unsourced: {problem}"));
    } else if let Err(problem) = platform::recompute_unsourced(
        &spec.package,
        &generated.unsourced,
        &triples::expand(&spec.triples).unwrap_or_default(),
    ) {
        out.push(format!("{label}: unsourced: {problem}"));
    }
}

/// The triples of a block are the ones its spec names, and every target tag
/// is a strict subset of them (condition C3). A block with a tagged entry
/// cannot be applied yet: clippy needs a per-target config for it.
fn triple_problems(block: &Block, generated: &Generated, label: &str, out: &mut Vec<String>) {
    let expected = triples::expand(&block.spec.triples);
    match &expected {
        Ok(list) if list.join(",") == generated.triples => {}
        Ok(list) => out.push(format!(
            "{label}: generated for [{}] but the spec says triples = `{}` ([{}]); regenerate",
            generated.triples,
            block.spec.triples,
            list.join(",")
        )),
        Err(problem) => out.push(format!("{label}: triples: {problem}")),
    }
    let all: Vec<&str> = generated.triples.split(',').collect();
    for entry in &generated.paths {
        let Some(tag) = triples::tag_of(entry) else {
            continue;
        };
        let tagged: Vec<&str> = tag.split(',').collect();
        if tagged.len() >= all.len() || tagged.iter().any(|triple| !all.contains(triple)) {
            out.push(format!(
                "{label}: the target tag of `{entry}` is not a strict subset of the block's triples"
            ));
        }
        if block.spec.applies == Applies::All {
            out.push(format!("{label}: `{entry}` exists on some triples only, so the block cannot be applied (`applies-to = \"all\"`) until clippy has a per-target config; no allow-invalid"));
        }
    }
}
