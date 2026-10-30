// SPDX-License-Identifier: AGPL-3.0-only
//! The closed, reviewed inventory of the generated tables (SL-R-PS771 item 1).
//!
//! Regenerate-and-compare holds the entries of a block, but it iterates the
//! tables that are in the file: a deleted table is regenerated as nothing and
//! compares equal to nothing. A deleted block bans nothing, so clippy stays
//! green while a ban disappears. This list is the other half of the holder:
//! the blocks and closure tables the criterion-3 sets need, one row each, kept
//! in code like [`crate::lockfile::REVIEWED_PINS`] and changed only in a
//! reviewed edit of this file. The stable rule ([`Inventory::problems`])
//! fails on a row with no table, a table with no row, and a row that
//! differs from its table in any key that decides what the block covers:
//! `selector`, `item`, `package`, `version`, `member` and `triples` of a block;
//! `docs-package`, `docs-version`, `extra-features` and `triples` of a
//! closure table, and `applies-to` of a block. The keys a regeneration
//! writes are not here (the regeneration compares them). `applies-to` is
//! here because turning an applied block back into a staged one removes its
//! bans as silently as deleting it: the card in `consumer` changes the key
//! in the list and its row in one reviewed edit, and this file is the one
//! generator file whose edit does not need a regeneration
//! ([`super::stamp::tool_files`] leaves it out of the generator sha).
//!
//! [`Inventory::unread`] is the third list: dependents of a block package
//! (and platform modules of `std`) that a person read and found to add no
//! method to the listed items. It is empty until a reviewed edit adds a row,
//! and a row is the only way for an `applies-to = "all"` block to pass the
//! gate of [`super::dependents`] before the generator reads those crates itself (PS-793).

use super::block::{Block, Closure};
use std::collections::BTreeSet;

/// One row of the block inventory: the keys that decide what a block covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRow {
    /// The `id` key.
    pub id: String,
    /// The `selector` key.
    pub selector: String,
    /// The `item` key.
    pub item: String,
    /// The `package` key.
    pub package: String,
    /// The `version` key.
    pub version: String,
    /// The `member` key.
    pub member: String,
    /// The `triples` key.
    pub triples: String,
    /// The `applies-to` key: `none` (staged) or `all`.
    pub applies: String,
}

/// One row of the closure-table inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureRow {
    /// The `member` key (the label of the documentation crate).
    pub member: String,
    /// The `docs-package` key.
    pub docs_package: String,
    /// The `docs-version` key.
    pub docs_version: String,
    /// The `extra-features` key, `-` when the table has none.
    pub extra_features: String,
    /// The `triples` key, `all` when the table has none.
    pub triples: String,
    /// The `store` key, `-` when the table has none.
    pub store: String,
    /// What the table's `unread` list must be: `-` for an empty list, else the
    /// [`unread_digest`] of the reviewed list. A regeneration that changes the
    /// list changes the digest in the same reviewed edit of this file (PS-793).
    pub unread: String,
}

/// A crate or platform module that was read by a person, not by the generator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadRow {
    /// `std` for a `std` block, otherwise the `member` of the closure table.
    pub owner: String,
    /// `name version` of a dependent, or the path of a platform module.
    pub item: String,
    /// What was read and why it adds no method.
    pub reason: String,
}

/// The three lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    /// What the `std_unread` list of the stamp must be (see [`ClosureRow::unread`]).
    pub std_unread: String,
    /// The blocks the list must hold.
    pub blocks: Vec<BlockRow>,
    /// The closure tables the list must hold.
    pub closures: Vec<ClosureRow>,
    /// Reviewed exceptions of the dependents gate.
    pub unread: Vec<UnreadRow>,
}

impl Default for Inventory {
    fn default() -> Inventory {
        Inventory {
            std_unread: NO_UNREAD.to_owned(),
            blocks: Vec::new(),
            closures: Vec::new(),
            unread: Vec::new(),
        }
    }
}

/// The digest field of a list that must be empty.
const NO_UNREAD: &str = "-";

/// The reviewed form of an `unread` list: `-` when empty, else the checksum of
/// its sorted lines. The generator writes the list and a hand edit can empty
/// it or add to it; this value is the part only a reviewed edit of this file
/// changes, so a list that is not the reviewed one fails `just guards`.
#[must_use]
pub fn unread_digest(lines: &[String]) -> String {
    if lines.is_empty() {
        return NO_UNREAD.to_owned();
    }
    let mut sorted = lines.to_vec();
    sorted.sort();
    super::block::checksum(&sorted)
}

/// `id|selector|item|package|version|member|triples|applies-to`, one block per line.
const BLOCKS: &str = "\
digest-010-digest|methods-of|digest::Digest|digest|0.10.7|docs-digest-0-10-7|all|none
digest-010-dyn-digest|methods-of|digest::DynDigest|digest|0.10.7|docs-digest-0-10-7|all|none
digest-010-update|methods-of|digest::Update|digest|0.10.7|docs-digest-0-10-7|all|none
digest-010-fixed-output|methods-of|digest::FixedOutput|digest|0.10.7|docs-digest-0-10-7|all|none
digest-010-fixed-output-reset|methods-of|digest::FixedOutputReset|digest|0.10.7|docs-digest-0-10-7|all|none
digest-010-mac|methods-of|digest::Mac|digest|0.10.7|docs-digest-0-10-7|all|none
digest-011-digest|methods-of|digest::Digest|digest|0.11.3|docs-digest-0-11-3|all|none
digest-011-dyn-digest|methods-of|digest::DynDigest|digest|0.11.3|docs-digest-0-11-3|all|none
digest-011-update|methods-of|digest::Update|digest|0.11.3|docs-digest-0-11-3|all|none
digest-011-fixed-output|methods-of|digest::FixedOutput|digest|0.11.3|docs-digest-0-11-3|all|none
digest-011-fixed-output-reset|methods-of|digest::FixedOutputReset|digest|0.11.3|docs-digest-0-11-3|all|none
digest-011-mac|methods-of|digest::Mac|digest|0.11.3|docs-digest-0-11-3|all|none
hkdf-generic|methods-of|hkdf::GenericHkdf|hkdf|0.13.0|docs-hkdf-0-13-0|all|none
hkdf-extract|methods-of|hkdf::GenericHkdfExtract|hkdf|0.13.0|docs-hkdf-0-13-0|all|none
rand-09-functions|module-functions|rand|rand|0.9.5|docs-rand-0-9-5|all|none
rand-09-rng|methods-of|rand::Rng|rand|0.9.5|docs-rand-0-9-5|all|none
rand-09-thread-rng|methods-of|rand::rngs::ThreadRng|rand|0.9.5|docs-rand-0-9-5|all|none
rand-09-std-rng|methods-of|rand::rngs::StdRng|rand|0.9.5|docs-rand-0-9-5|all|none
rand-010-functions|module-functions|rand|rand|0.10.3|docs-rand-0-10-3|all|none
rand-010-rngext|methods-of|rand::RngExt|rand|0.10.3|docs-rand-0-10-3|all|none
rand-010-thread-rng|methods-of|rand::rngs::ThreadRng|rand|0.10.3|docs-rand-0-10-3|all|none
rand-010-std-rng|methods-of|rand::rngs::StdRng|rand|0.10.3|docs-rand-0-10-3|all|none
rand-core-06-rngcore|methods-of|rand_core::RngCore|rand_core|0.6.4|docs-rand-core-0-6-4|all|none
rand-core-06-seedablerng|methods-of|rand_core::SeedableRng|rand_core|0.6.4|docs-rand-core-0-6-4|all|none
rand-core-06-osrng|methods-of|rand_core::OsRng|rand_core|0.6.4|docs-rand-core-0-6-4|all|none
rand-core-09-rngcore|methods-of|rand_core::RngCore|rand_core|0.9.5|docs-rand-core-0-9-5|all|none
rand-core-09-tryrngcore|methods-of|rand_core::TryRngCore|rand_core|0.9.5|docs-rand-core-0-9-5|all|none
rand-core-09-seedablerng|methods-of|rand_core::SeedableRng|rand_core|0.9.5|docs-rand-core-0-9-5|all|none
rand-core-09-osrng|methods-of|rand_core::OsRng|rand_core|0.9.5|docs-rand-core-0-9-5|all|none
rand-core-010-rng|methods-of|rand_core::Rng|rand_core|0.10.1|docs-rand-core-0-10-1|all|none
rand-core-010-tryrng|methods-of|rand_core::TryRng|rand_core|0.10.1|docs-rand-core-0-10-1|all|none
rand-core-010-seedablerng|methods-of|rand_core::SeedableRng|rand_core|0.10.1|docs-rand-core-0-10-1|all|none
getrandom-02-functions|module-functions|getrandom|getrandom|0.2.17|docs-getrandom-0-2-17|all|none
getrandom-03-functions|module-functions|getrandom|getrandom|0.3.4|docs-getrandom-0-3-4|all|none
getrandom-04-functions|module-functions|getrandom|getrandom|0.4.3|docs-getrandom-0-4-3|all|none
getrandom-04-sys-rng|methods-of|getrandom::SysRng|getrandom|0.4.3|docs-getrandom-0-4-3|all|none
tokio-instant|methods-of|tokio::time::Instant|tokio|1.54.1|docs-tokio-1-54-1|unix,windows|none
tokio-fs|module-surface|tokio::fs|tokio|1.54.1|docs-tokio-1-54-1|unix,windows|none
tokio-process-command|methods-of|tokio::process::Command|tokio|1.54.1|docs-tokio-1-54-1|unix,windows|none
std-instant|methods-of|std::time::Instant|std|1.99.1|none|all|none
std-fs|module-surface|std::fs|std|1.99.1|none|all|none
std-process-command|methods-of|std::process::Command|std|1.99.1|none|all|none
std-os-unix-fs|module-surface|std::os::unix::fs|std|1.99.1|none|unix|none
std-os-windows-fs|module-surface|std::os::windows::fs|std|1.99.1|none|windows|none
sdk-returning-std-instant|returning|std::time::Instant|std|1.99.1|closure-pigeon-sdk|unix,windows|none
sdk-returning-tokio-instant|returning|tokio::time::Instant|tokio|1.54.1|closure-pigeon-sdk|unix,windows|none
node-taking-rand-core-06-rngcore|taking-bound|rand_core::RngCore|rand_core|0.6.4|closure-pigeon-node|unix,windows|none
node-taking-rand-core-09-rngcore|taking-bound|rand_core::RngCore|rand_core|0.9.5|closure-pigeon-node|unix,windows|none
node-taking-rand-core-09-tryrngcore|taking-bound|rand_core::TryRngCore|rand_core|0.9.5|closure-pigeon-node|unix,windows|none
node-taking-rand-core-010-rng|taking-bound|rand_core::Rng|rand_core|0.10.1|closure-pigeon-node|unix,windows|none
node-taking-rand-core-010-tryrng|taking-bound|rand_core::TryRng|rand_core|0.10.1|closure-pigeon-node|unix,windows|none";

/// `member|docs-package|docs-version|extra-features|triples|store|unread`, one table per line.
const CLOSURES: &str = "\
docs-digest-0-10-7|digest|0.10.7|-|all|-|sha256:f8ebe368208678f181538c5c319ce9510663c3cc75dd231b28aa664abb5e2776
docs-digest-0-11-3|digest|0.11.3|-|all|-|sha256:af0cd5e637c141008ce37dfe2f580383506aac8fc2a851d830a8b2d67f2e48f2
docs-hkdf-0-13-0|hkdf|0.13.0|-|all|-|sha256:86e5942684dab9c00b066cb28955b05be066bcd1d5f866a9927169a62ba5b4f1
docs-rand-0-9-5|rand|0.9.5|-|all|-|sha256:7ead44609523a87efbfdbcc9b18ce0aa5811588ca2d0b5c426d1cea976226465
docs-rand-0-10-3|rand|0.10.3|-|all|-|sha256:1d48d4861a5fad568ba9b2dc872dbb20c94813d2a1f58d3fcfe81730c2a55646
docs-rand-core-0-6-4|rand_core|0.6.4|-|all|-|sha256:d6348bc6abebac927e3e5c21e2c118baaf19e6b079a1bf76a5041f313ce1e659
docs-rand-core-0-9-5|rand_core|0.9.5|-|all|-|sha256:7ead44609523a87efbfdbcc9b18ce0aa5811588ca2d0b5c426d1cea976226465
docs-rand-core-0-10-1|rand_core|0.10.1|-|all|-|sha256:985b8fddf81877826da2da9e268380d8302b00a02c069009e7ed5f4adab25b52
docs-getrandom-0-2-17|getrandom|0.2.17|-|all|-|sha256:db9f4248a5fc4bc3ee820ad3ab4bd6dc1d0d21ac95371f65dbf05cd0f40c605a
docs-getrandom-0-3-4|getrandom|0.3.4|-|all|-|sha256:04dfba24baa4f55f2953779ee967877d72945af02a5049d061340723adf1f807
docs-getrandom-0-4-3|getrandom|0.4.3|-|all|-|sha256:985b8fddf81877826da2da9e268380d8302b00a02c069009e7ed5f4adab25b52
docs-tokio-1-54-1|tokio|1.54.1|fs,process|unix,windows|-|sha256:075be48f5ba51bc0114b0fd22dd6550a7e1f58aa2475030d09c751c81eedfe4a
closure-pigeon-sdk|pigeon-sdk|0.0.0|-|unix,windows|readers|sha256:ae2dd994434e4b2cb22792c054814391261c13e6051d0775a6e076c1869fbd4c
closure-pigeon-node|pigeon-node|0.0.0|-|unix,windows|readers|sha256:ae2dd994434e4b2cb22792c054814391261c13e6051d0775a6e076c1869fbd4c";

/// The reviewed digest of the `std_unread` list of the stamp (see [`unread_digest`]).
const STD_UNREAD: &str = "sha256:7e100d760dfedfd9bb630bad14b0bbb055c55f37ac513e81503490be0ab127fa";

/// `owner|item|reason`: crates and modules read by a person. Empty on purpose.
const UNREAD: &str = "";

fn rows<const N: usize>(text: &str, what: &str) -> Result<Vec<[String; N]>, String> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let fields: Vec<String> = line.split('|').map(str::to_owned).collect();
            let count = fields.len();
            let fields: [String; N] = fields
                .try_into()
                .map_err(|_| format!("{what} row `{line}` has {count} fields, expected {N}"))?;
            if fields.iter().any(|field| field.trim().is_empty()) {
                Err(format!("{what} row `{line}` has an empty field"))
            } else {
                Ok(fields)
            }
        })
        .collect()
}

impl Inventory {
    /// No row: for a workspace that has no generated tables (a test root).
    #[must_use]
    pub fn empty() -> Inventory {
        Inventory::default()
    }

    /// The inventory of this repository.
    ///
    /// # Errors
    /// If a row of the tables above is malformed or a key is given twice.
    pub fn committed() -> Result<Inventory, String> {
        let mut inventory = Inventory::parse(BLOCKS, CLOSURES, UNREAD)?;
        STD_UNREAD.clone_into(&mut inventory.std_unread);
        Ok(inventory)
    }

    /// Reads the three texts.
    ///
    /// # Errors
    /// On a row with the wrong number of fields, an empty field or a repeated id or member.
    pub fn parse(blocks: &str, closures: &str, unread: &str) -> Result<Inventory, String> {
        let inventory = Inventory {
            std_unread: NO_UNREAD.to_owned(),
            blocks: rows::<8>(blocks, "block")?
                .into_iter()
                .map(
                    |[
                        id,
                        selector,
                        item,
                        package,
                        version,
                        member,
                        triples,
                        applies,
                    ]| BlockRow {
                        id,
                        selector,
                        item,
                        package,
                        version,
                        member,
                        triples,
                        applies,
                    },
                )
                .collect(),
            closures: rows::<7>(closures, "closure")?
                .into_iter()
                .map(
                    |[
                        member,
                        docs_package,
                        docs_version,
                        extra_features,
                        triples,
                        store,
                        unread,
                    ]| {
                        ClosureRow {
                            member,
                            docs_package,
                            docs_version,
                            extra_features,
                            triples,
                            store,
                            unread,
                        }
                    },
                )
                .collect(),
            unread: rows::<3>(unread, "unread")?
                .into_iter()
                .map(|[owner, item, reason]| UnreadRow {
                    owner,
                    item,
                    reason,
                })
                .collect(),
        };
        let mut ids = BTreeSet::new();
        for row in &inventory.blocks {
            if !ids.insert(row.id.as_str()) {
                return Err(format!("block id `{}` is in the inventory twice", row.id));
            }
        }
        let mut members = BTreeSet::new();
        for row in &inventory.closures {
            if !members.insert(row.member.as_str()) {
                return Err(format!(
                    "closure member `{}` is in the inventory twice",
                    row.member
                ));
            }
        }
        Ok(inventory)
    }

    /// Whether a person read `item` of `owner` (see [`UnreadRow`]).
    #[must_use]
    pub fn reviewed_unread(&self, owner: &str, item: &str) -> bool {
        self.unread
            .iter()
            .any(|row| row.owner == owner && row.item == item)
    }

    /// The message when the `std_unread` list of the stamp is not the reviewed
    /// one (see [`ClosureRow::unread`]).
    #[must_use]
    pub fn std_unread_problem(&self, recorded: &[String]) -> Option<String> {
        unread_difference("std", &self.std_unread, Some(recorded))
    }

    /// One message per difference between the inventory and the tables of the list.
    #[must_use]
    pub fn problems(&self, blocks: &[&Block], closures: &[&Closure]) -> Vec<String> {
        let mut found = Vec::new();
        for row in &self.blocks {
            match blocks.iter().find(|block| block.spec.id == row.id) {
                None => found.push(format!(
                    "reviewed block `{}` ({} of `{}` {}) is missing from the list: a deleted block bans nothing; restore it, or remove its row from {INVENTORY_PATH} in a reviewed edit",
                    row.id, row.item, row.package, row.version
                )),
                Some(block) => found.extend(block_differences(row, block)),
            }
        }
        for block in blocks {
            if !self.blocks.iter().any(|row| row.id == block.spec.id) {
                found.push(format!(
                    "block `{}` is not in the reviewed inventory: add its row to {INVENTORY_PATH} in a reviewed edit",
                    block.spec.id
                ));
            }
        }
        for row in &self.closures {
            match closures.iter().find(|closure| closure.member == row.member) {
                None => found.push(format!(
                    "reviewed closure table of `{}` ({} {}) is missing from the list; restore it, or remove its row from {INVENTORY_PATH} in a reviewed edit",
                    row.member, row.docs_package, row.docs_version
                )),
                Some(closure) => found.extend(closure_differences(row, closure)),
            }
        }
        for closure in closures {
            if !self.closures.iter().any(|row| row.member == closure.member) {
                found.push(format!(
                    "closure table of `{}` is not in the reviewed inventory: add its row to {INVENTORY_PATH} in a reviewed edit",
                    closure.member
                ));
            }
            if !blocks
                .iter()
                .any(|block| block.spec.member == closure.member)
            {
                found.push(format!(
                    "closure table of `{}` is read by no block",
                    closure.member
                ));
            }
        }
        found
    }
}

/// Where this list lives, for the messages.
const INVENTORY_PATH: &str = "tools/guards/src/generated/inventory.rs";

fn differences(label: &str, pairs: &[(&str, &str, &str)]) -> Vec<String> {
    pairs
        .iter()
        .filter(|(_, expected, found)| expected != found)
        .map(|(key, expected, found)| {
            format!(
                "{label}: `{key}` is `{found}` but the reviewed inventory says `{expected}` ({INVENTORY_PATH}); an edited row covers something else than was reviewed"
            )
        })
        .collect()
}

fn block_differences(row: &BlockRow, block: &Block) -> Vec<String> {
    let spec = &block.spec;
    differences(
        &format!("block `{}`", row.id),
        &[
            ("selector", &row.selector, spec.selector.name()),
            ("item", &row.item, &spec.item),
            ("package", &row.package, &spec.package),
            ("version", &row.version, &spec.version),
            ("member", &row.member, &spec.member),
            ("triples", &row.triples, &spec.triples),
            ("applies-to", &row.applies, spec.applies.key()),
        ],
    )
}

fn closure_differences(row: &ClosureRow, closure: &Closure) -> Vec<String> {
    differences(
        &format!("closure table of `{}`", row.member),
        &[
            ("docs-package", &row.docs_package, &closure.docs_package),
            ("docs-version", &row.docs_version, &closure.docs_version),
            (
                "extra-features",
                &row.extra_features,
                closure.extra_features.as_deref().unwrap_or("-"),
            ),
            (
                "triples",
                &row.triples,
                closure.triples.as_deref().unwrap_or("all"),
            ),
            ("store", &row.store, closure.store.as_deref().unwrap_or("-")),
        ],
    )
    .into_iter()
    .chain(unread_difference(
        &format!("closure table of `{}`", row.member),
        &row.unread,
        closure.unread.as_deref(),
    ))
    .collect()
}

/// A message when `recorded` is not the reviewed `unread` list. A table with
/// no list is reported by the dependents check, not here.
fn unread_difference(label: &str, reviewed: &str, recorded: Option<&[String]>) -> Option<String> {
    let found = unread_digest(recorded?);
    (found != reviewed).then(|| {
        format!(
            "{label}: the `unread` list digests to `{found}` but the reviewed inventory says `{reviewed}` ({INVENTORY_PATH}); a list that was edited or regenerated is reviewed by changing its digest in that file, never by editing the list"
        )
    })
}

#[cfg(test)]
mod tests;
