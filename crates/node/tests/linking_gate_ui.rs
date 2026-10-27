// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the linking gate (PS-615, ADR 0025 §2.6.2, SL-T610
//! E2 and E4): `IntroService::open_linking_queue` takes the
//! `VerifiedLinkingBundle` witness and nothing else, and `close_linking_queue`
//! is not part of the public surface.
//!
//! `tests/ui/fail/*.rs` each try one forbidden call and must **not compile**;
//! the expected compiler output sits in the `.stderr` next to each, so a file
//! that stops compiling for another reason (a typo, a missing import) is also
//! caught. `tests/ui/pass/*.rs` is the negative control: the same imports and
//! the permitted call shapes compile, so the failures above cannot be the
//! harness. The pass file pins the exact signature of `open_linking_queue`
//! (`fn(&IntroService, &VerifiedLinkingBundle)`, no return value).
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-node --test linking_gate_ui`
//! and review the diff: every file must still complain about the call named by
//! its file name.

#[test]
fn the_linking_queue_gate_accepts_only_the_witness_and_hides_the_close() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}
