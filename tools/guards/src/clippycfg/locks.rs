// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed `Cargo.lock` of every tooling workspace, each pinned by the SHA-256 of its bytes.
//!
//! The product workspace is held by the `[bans] allow` list of `deny.toml` (every package of the build graph
//! is a row pinned `=x.y.z`; a macro of a package expands in a member only when its row carries `reviewed:` text) with the
//! macro-export census (`just census`).
//! The tooling workspaces (`tools/guards`, the keylint workspace, `tools/dev/selftest`) are compiled by
//! the same stable clippy but are not members of that run, so their procedural macros are held here, the
//! same way as the build scripts of [`super::scripts`]: a lock file is a closed description of the crates
//! a workspace can load, and a change to it (a new package, a new dependency edge, another version or
//! checksum) is a reviewed change of its row. Each row names the procedural-macro crates of its lock and
//! states that it holds no identifier joiner (`paste`, `pastey`) and no toolchain discriminator
//! (`rustversion`); the run refuses those three names in any tooling lock as well, whatever the digest
//! says, because they can spell a `cfg` predicate from pieces that no text names.
//!
//! The lock files are the tracked ones under `tools/` ([`super::tooling`]); nothing here runs
//! `cargo metadata` over a tooling workspace.

use std::collections::BTreeMap;

/// One reviewed tooling lock file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewedLock {
    /// The lock file, relative to the workspace root, with `/`.
    pub path: &'static str,
    /// SHA-256 of the file's bytes, 64 lowercase hex digits.
    pub sha256: &'static str,
    /// The procedural-macro packages of the lock (every one of them is named in the reason).
    pub macro_crates: &'static [&'static str],
    /// What was reviewed: the macro crates and the absence of a joiner or discriminator.
    pub reason: &'static str,
}

/// Packages that no tooling lock may hold: identifier joiners and a toolchain discriminator.
pub const FORBIDDEN_PACKAGES: &[&str] = &["paste", "pastey", "rustversion"];

/// Every `Cargo.lock` under `tools/` outside the exempt fixture trees.
pub const REVIEWED_TOOLING_LOCKS: &[ReviewedLock] = &[
    ReviewedLock {
        path: "tools/dev/selftest/Cargo.lock",
        sha256: "6b2eee9f72d3f2a8e92879023102df1fbf5e6ec13265cee7feb4ab9b06bc38ed",
        macro_crates: &[],
        reason: "11 packages (sha2 and its digest, generic-array, typenum, libc, cfg-if and cpufeatures chain); no procedural-macro crate, so no macro expands from a dependency; no joiner (paste, pastey) and no discriminator (rustversion)",
    },
    ReviewedLock {
        path: "tools/guards/Cargo.lock",
        sha256: "812003aa7327ca4f37c98dd6a2913fc6bf71d36620d1c7b7a470f7f36e6b7ee3",
        macro_crates: &["serde_derive", "thiserror-impl"],
        reason: "24 packages; procedural-macro crates serde_derive 1.0.229 and thiserror-impl 2.0.21 (identifiers built from a fixed prefix and an index or field name, no build script, no cfg written, no environment read besides CARGO_PKG_VERSION_PATCH for a private-name suffix); no joiner (paste, pastey) and no discriminator (rustversion)",
    },
    ReviewedLock {
        path: "tools/guards/keylint/Cargo.lock",
        sha256: "2c2493aae8d58da21af32ec8b7b68dfbd753daad016c05346655698c047067f8",
        macro_crates: &["serde_derive", "thiserror-impl"],
        reason: "34 packages; procedural-macro crates serde_derive 1.0.229 and thiserror-impl 2.0.21 (identifiers built from a fixed prefix and an index or field name, no build script, no cfg written, no environment read besides CARGO_PKG_VERSION_PATCH for a private-name suffix); no joiner (paste, pastey) and no discriminator (rustversion)",
    },
];

/// What is wrong between `table` and `found` (workspace-relative path of every tooling lock file
/// with the SHA-256 of its bytes).
#[must_use]
pub fn problems(table: &[ReviewedLock], found: &BTreeMap<String, String>) -> Vec<String> {
    let mut problems = Vec::new();
    for (path, digest) in found {
        match table.iter().find(|row| row.path == path) {
            None => problems.push(format!(
                "{path}: tooling lock without a reviewed row (sha256 {digest}); a lock decides which procedural macros can expand in the workspace, so review it (macro crates, no paste, pastey or rustversion) and add a row to REVIEWED_TOOLING_LOCKS (tools/guards/src/clippycfg/locks.rs)"
            )),
            Some(row) if row.sha256 != digest => problems.push(format!(
                "{path}: sha256 is {digest}, the reviewed row says {}; review the change (every procedural-macro crate of the new lock, and that none is a joiner or a discriminator), then update the row",
                row.sha256
            )),
            Some(_) => {}
        }
    }
    for row in table {
        if !found.contains_key(row.path) {
            problems.push(format!(
                "{}: a reviewed row names a tooling lock the tooling tree no longer has; remove the row",
                row.path
            ));
        }
    }
    problems
}

/// The packages of `lock_text` (a `Cargo.lock`) that no tooling lock may hold.
#[must_use]
pub fn forbidden_packages(lock_text: &str) -> Vec<&'static str> {
    FORBIDDEN_PACKAGES
        .iter()
        .copied()
        .filter(|forbidden| {
            lock_text
                .lines()
                .any(|line| line.trim() == format!("name = \"{forbidden}\""))
        })
        .collect()
}
