// SPDX-License-Identifier: AGPL-3.0-only
//! Generated clippy entry sets (PS-771, plan decision D3): blocks of
//! `tools/guards/clippy-bans.toml` that list "every method of type or trait X
//! of package P at version V" (and the module forms) from the rustdoc JSON of
//! the pinned nightly, so a method added upstream cannot appear unread.
//!
//! Holder (SL-PS771H, accepted with conditions C1 to C10): a generated text
//! artifact whose source is machine-readable, held by regenerate-and-compare.
//!
//! - [`regen`]: rebuilds every table from a store of rustdoc JSON; the host
//!   recipe `just clippy-sets-check` fails when the committed text differs.
//!   Reading: [`rustdoc`] (strict reader), [`names`] (public paths, globs),
//!   [`corpus`] (the documents of one `cargo doc -p <member>` run, keyed by
//!   unit), [`select`] (the selectors), [`exclusions`] (the closed list of
//!   traits that become no entry).
//! - [`stable`]: what `just guards` can check without the nightly: checksum,
//!   pin table, locked versions, locked closure of each member, nightly date,
//!   the `rust-std` of the nine triples in the image, the target tags.
//! - [`docs`] (C2, C3): the scratch crate that documents one block package with
//!   the workspace-resolved features of its whole closure.
//! - [`stamp`] (C2): the inputs stamp a regeneration writes (lock entries,
//!   resolved features, toolchain bound, nightly date, `format_version`, sha-256
//!   of the generator) and the stable-side recomputation of every field.
//! - [`triples`] (C3): the nine-triple matrix and the union of the per-triple
//!   selections; an entry absent on a triple of its block carries a target tag.
//! - [`block`] and [`parse`]: the table format and its canonical rendering.
//! - [`inventory`] (SL-R-PS771 item 1): the closed list of blocks and closure
//!   tables the list must hold; a deleted, extra or edited table fails.
//! - [`dependents`] and [`platform`] (SL-R-PS771 items 2 and 4): the crates and
//!   platform modules the generator does not read, and the gate that refuses
//!   to apply a block while one is open.
//!
//! Blocks are staged (`applies-to = "none"`) until the card named in
//! `consumer` applies them; a staged block bans nothing and is not coverage
//! (C8).

pub mod block;
pub mod cfgs;
pub mod cli;
pub mod corpus;
pub mod dependents;
pub mod docs;
pub mod error;
pub mod exclusions;
pub mod inventory;
mod names;
pub mod parse;
pub mod platform;
pub mod readers;
pub mod regen;
pub mod rustdoc;
pub mod scan;
pub mod select;
pub mod signature;
pub mod stable;
pub mod stamp;
#[cfg(test)]
mod testsupport;
pub mod triples;

pub use block::{Applies, Block, Closure, Table};
pub use error::GenError;
pub use parse::split;

use crate::clippybans::{Ban, Kind};

fn kind_of(name: &str) -> Option<Kind> {
    match name {
        "function" => Some(Kind::Function),
        "method" => Some(Kind::Method),
        "trait-method" => Some(Kind::TraitMethod),
        "type" => Some(Kind::Type),
        _ => None,
    }
}

/// The bans of the blocks with `applies-to = "all"`, in file order. A path
/// two blocks share is listed once. Malformed entry lines are skipped here:
/// [`stable::check`] reports them.
#[must_use]
pub fn applied_bans(tables: &[Table]) -> Vec<Ban> {
    let mut seen = std::collections::BTreeSet::new();
    let mut bans = Vec::new();
    for table in tables {
        let Table::Block(block) = table else {
            continue;
        };
        let (Applies::All, Some(generated)) = (block.spec.applies, &block.generated) else {
            continue;
        };
        for entry in &generated.paths {
            // A per-target entry cannot reach a member's `clippy.toml` yet (the
            // stable rule reports an applied block that holds one).
            let Some((kind_name, path)) = entry
                .split_once(' ')
                .filter(|(_, path)| !path.contains(" @"))
            else {
                continue;
            };
            let (Some(kind), Some(package)) = (kind_of(kind_name), path.split("::").next()) else {
                continue;
            };
            if !seen.insert(path.to_owned()) {
                continue;
            }
            let own = package.replace('_', "-") == block.spec.package.replace('_', "-");
            bans.push(Ban {
                path: path.to_owned(),
                kind,
                package: package.to_owned(),
                version: own.then(|| block.spec.version.clone()),
                reason: format!(
                    "{} (generated block {}, {})",
                    block.spec.reason, block.spec.id, block.spec.consumer
                ),
                source: block.spec.source.clone(),
                pinned: own && block.spec.package != "std",
                line: block.line,
            });
        }
    }
    bans
}

#[cfg(test)]
mod tests;
