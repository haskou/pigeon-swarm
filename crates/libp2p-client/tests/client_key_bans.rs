// SPDX-License-Identifier: AGPL-3.0-only
//! The client peer key bans fire (ADR 0018 section 8, row O3): no crate of a client gives a
//! `SwarmBuilder` a key it already has, builds a libp2p key from bytes or takes its private bytes
//! out, so the key cannot be stored. That each connection has a new key is held by
//! `client_presence` in `tests/it`.
//!
//! A row that names nothing forbids nothing, and clippy says so only in a warning. Each test runs
//! clippy on `tests/clippy_controls/forbidden_client_key_calls.rs` with the `clippy.toml` of one
//! guarded crate, and the errors must be the rows of that file. The control is one file of this
//! crate because the front ends cannot name `libp2p`; that a row resolves in the closure of its own
//! crate is held by `the_real_workspace_has_no_unexpected_configuration_warning` of `tools/guards`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test: a failure stops it, and the setting for tests does not reach its helpers"
)]

use std::{path::PathBuf, process::Command};

/// The name of the negative-control example.
const CONTROL: &str = "forbidden_client_key_calls";

/// The ban on a reused key, which a crate without `libp2p` in its closure cannot carry.
const REUSED: (&str, usize) = ("libp2p::SwarmBuilder::with_existing_identity", 3);

/// The other banned methods, with how often the control reaches each.
const METHODS: [(&str, usize); 9] = [
    ("libp2p_identity::Keypair::ed25519_from_bytes", 3),
    ("libp2p_identity::Keypair::from_protobuf_encoding", 3),
    ("libp2p_identity::ed25519::Keypair::try_from_bytes", 1),
    ("libp2p_identity::ed25519::SecretKey::try_from_bytes", 1),
    ("libp2p_identity::Keypair::to_protobuf_encoding", 3),
    ("libp2p_identity::Keypair::try_into_ed25519", 3),
    ("libp2p_identity::Keypair::derive_secret", 3),
    ("libp2p_identity::ed25519::Keypair::to_bytes", 1),
    ("libp2p_identity::ed25519::Keypair::secret", 1),
];

/// The banned types, with how often the control names each.
const TYPES: [(&str, usize); 2] = [
    ("libp2p_identity::ed25519::Keypair", 4),
    ("libp2p_identity::ed25519::SecretKey", 2),
];

fn directory_of(member: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(member)
}

/// The rows of the `clippy.toml` of `member` that name `libp2p` or its identity crate, in order.
fn client_key_rows(member: &str) -> Vec<String> {
    let text = std::fs::read_to_string(directory_of(member).join("clippy.toml")).unwrap();
    text.lines()
        .filter_map(|line| line.trim_start().strip_prefix("{ path = \""))
        .filter_map(|row| row.split_once('"'))
        .map(|(path, _)| path.to_owned())
        .filter(|path| path.starts_with("libp2p::") || path.starts_with("libp2p_identity::"))
        .collect()
}

/// Runs clippy on the control with the configuration of `member` and returns its report.
fn refused_with(member: &str) -> String {
    let output = Command::new(env!("CARGO"))
        .env("CLIPPY_CONF_DIR", directory_of(member))
        .env("CARGO_TERM_COLOR", "never")
        .args(["clippy", "--locked", "--no-deps", "--manifest-path"])
        .arg(directory_of("crates/libp2p-client").join("Cargo.toml"))
        .args(["--features", "lint-negative-controls", "--example", CONTROL])
        .args(["--", "-A", "warnings"])
        .args(["-D", "clippy::disallowed_methods"])
        .args(["-D", "clippy::disallowed_types"])
        .output()
        .expect("cargo clippy can be started");
    let report = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "{member}: the control is clean:\n{report}"
    );
    report
}

/// The rows of `member` are exactly `methods` and [`TYPES`], and each fires on every use.
fn assert_bans(member: &str, methods: &[(&str, usize)]) {
    let rows: Vec<_> = methods.iter().chain(&TYPES).map(|(row, _)| *row).collect();
    assert_eq!(client_key_rows(member), rows, "the rows of {member}");

    let report = refused_with(member);

    for (kind, expected) in [("method", methods), ("type", &TYPES)] {
        for (row, uses) in expected {
            let refused = format!("use of a disallowed {kind} `{row}`");
            let count = report.matches(&refused).count();
            assert_eq!(count, *uses, "{member}: `{row}`:\n{report}");
        }
        let uses: usize = expected.iter().map(|(_, uses)| uses).sum();
        let all = report
            .matches(&format!("use of a disallowed {kind} "))
            .count();
        assert_eq!(all, uses, "{member}: no other {kind}:\n{report}");
    }
}

fn with_the_reused_key() -> Vec<(&'static str, usize)> {
    [REUSED].into_iter().chain(METHODS).collect()
}

#[test]
fn the_client_adapters_reuse_store_and_export_no_peer_key() {
    assert_bans("crates/libp2p-client", &with_the_reused_key());
}

#[test]
fn the_cli_reuses_stores_and_exports_no_peer_key() {
    assert_bans("crates/cli", &with_the_reused_key());
}

#[test]
fn the_desktop_client_reuses_stores_and_exports_no_peer_key() {
    assert_bans("apps/client", &with_the_reused_key());
}

/// The sdk names `PeerId` through the identity crate and has no `libp2p` in its closure.
#[test]
fn the_sdk_stores_and_exports_no_peer_key() {
    assert_bans("crates/sdk", &METHODS);
}

/// The Node.js binding has no dependency yet, so no row would name anything there. The change that
/// gives it one adds the rows of the cli and a test like the ones above.
#[test]
fn the_node_binding_has_no_rows_because_it_reaches_no_peer_key() {
    let manifest = directory_of("crates/sdk-node").join("Cargo.toml");
    let text = std::fs::read_to_string(manifest).unwrap();

    assert!(!text.contains("dependencies"), "add the bans:\n{text}");
    assert_eq!(client_key_rows("crates/sdk-node"), [""; 0]);
}
