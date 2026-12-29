// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed build scripts of the repository, each pinned by the SHA-256 of its bytes.
//!
//! A build script can print `cargo:rustc-cfg=…` for any name, and it can detect a clippy run (cargo
//! hands every build script the `RUSTC_WORKSPACE_WRAPPER` variable, and `clippy-driver` is the
//! wrapper) and emit a custom cfg only then. It can also assemble the directive from pieces at run
//! time. No text scan reads that, so the holder is a reviewed digest (guide "Holder first", the case
//! "a file where rustc cannot forbid an in-module edit"): in the real repository every build script,
//! of a member or of a tooling crate, must have a row here, with the digest of its current bytes.
//! Changing a script is a reviewed change of its row; a script without a row, and a row without a
//! script, both fail the run.
//!
//! The rule runs where the workspace holds `tools/guards/Cargo.toml` (this repository): the hand
//! written fixture workspaces have build scripts of their own that no row describes.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// One reviewed build script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewedScript {
    /// The script, relative to the workspace root, with `/`.
    pub path: &'static str,
    /// SHA-256 of the file's bytes, 64 lowercase hex digits.
    pub sha256: &'static str,
    /// What the script does and why it sets no cfg.
    pub reason: &'static str,
}

/// Every build script of the repository (members and tooling crates).
pub const REVIEWED_BUILD_SCRIPTS: &[ReviewedScript] = &[
    ReviewedScript {
        path: "crates/proto/build.rs",
        sha256: "7d6e345a314144f1e35491f8080c3745bd8f7ce4fae8b85798f35535498322bb",
        reason: "prints rerun-if-changed for three .proto files and runs prost_build::compile_protos on them with skip_debug on RegisterRequest; prints no rustc-cfg and reads no environment variable (its generated files are pinned in APPROVED_BUILD_SCRIPTS)",
    },
    ReviewedScript {
        path: "crates/macos/build.rs",
        sha256: "9051266a1d740fc963ae35304fed4a4a33ab6398627fb86bb6d141f00e6d93df",
        reason: "runs xcrun swiftc on crates/macos/swift for Apple silicon on a Mac and prints link lines; prints no rustc-cfg",
    },
];

/// The SHA-256 of `data` as 64 lowercase hex digits (the `RustCrypto` `sha2` crate).
#[must_use]
pub fn hex_digest(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            // Writing to a `String` cannot fail.
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// What is wrong between `table` and `found` (workspace-relative path of every build script the
/// repository has, with the digest of its bytes).
#[must_use]
pub fn problems(table: &[ReviewedScript], found: &BTreeMap<String, String>) -> Vec<String> {
    let mut problems = Vec::new();
    for (path, digest) in found {
        match table.iter().find(|row| row.path == path) {
            None => problems.push(format!(
                "{path}: build script without a reviewed row (sha256 {digest}); a build script can print `rustc-cfg` for a name that only a clippy run sets, so review it and add a row to REVIEWED_BUILD_SCRIPTS (tools/guards/src/clippycfg/scripts.rs)"
            )),
            Some(row) if row.sha256 != digest => problems.push(format!(
                "{path}: sha256 is {digest}, the reviewed row says {}; review the change (it must still set no cfg that clippy and the product build read differently), then update the row",
                row.sha256
            )),
            Some(_) => {}
        }
    }
    for row in table {
        if !found.contains_key(row.path) {
            problems.push(format!(
                "{}: a reviewed row names a build script the workspace no longer has; remove the row",
                row.path
            ));
        }
    }
    problems
}
