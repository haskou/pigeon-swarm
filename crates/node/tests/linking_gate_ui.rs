// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the linking gate (ADR 0025 §2.6.2):
//! `IntroService::open_linking_queue` takes the `VerifiedLinkingBundle` witness and
//! nothing else, and `close_linking_queue` is not part of the public surface.
//! The `node_charter_*` cases hold the charter of the challenge nonce draw (ADR 0013
//! row 12): no literal, `Clone`, `Copy` or `Default`, only `NodeCharter::mint`.
//!
//! `tests/ui/fail/*.rs` each try one forbidden call and must **not compile**; the
//! expected compiler output sits in the `.stderr` next to each, so a file that stops
//! compiling for another reason is also caught. `tests/ui/pass/*.rs` is the negative
//! control: the permitted call shapes compile, so the failures cannot be the harness.
//!
//! `tests/gate_charter_ui/fail/*.rs` does the same for the one verification gate of a node
//! (spec 4.5, ADR 0014 section 2.6.3): a `VerificationGate<DirectoryGate>` is built only from the
//! `DirectoryCharter` that `DirectoryStores::open_for` makes, once, and every record store takes
//! that gate as a `NodeGate`, so no store holds a gate with a limit of its own.
//!
//! `tests/ui/fail/keypair_holder_*.rs` hold the traits that the node-side key holder lacks (ADR
//! 0031 section 5.5), and `support/key_call_bans.rs` runs clippy on the planted calls of the
//! libp2p key bans; both start a nested `cargo`, so they run in this binary, which is in the
//! `nested-cargo` group of `.config/nextest.toml`.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-node --test linking_gate_ui`
//! and review the diff: every file must still complain about the call named by its
//! file name.

#[path = "support/key_call_bans.rs"]
mod key_call_bans;

#[test]
fn the_linking_queue_gate_accepts_only_the_witness_and_hides_the_close() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}

#[test]
fn the_stores_of_a_node_hold_the_one_gate_its_charter_built() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/gate_charter_ui/pass/*.rs");
    ui.compile_fail("tests/gate_charter_ui/fail/*.rs");
}
