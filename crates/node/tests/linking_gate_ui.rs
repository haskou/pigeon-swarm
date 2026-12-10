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
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-node --test linking_gate_ui`
//! and review the diff: every file must still complain about the call named by its
//! file name.

#[test]
fn the_linking_queue_gate_accepts_only_the_witness_and_hides_the_close() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}
