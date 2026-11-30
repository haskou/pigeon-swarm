// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the trust record (spec section 3.2, "Verification"; ADR 0028 section
//! 2.6): the store applies a `TrustVerdict` that `pigeon_core::contacts::trust::decide` made and
//! never builds one, and a verdict is consumed by the one write it decides.
//!
//! `tests/trust_verdict_ui/fail/*.rs` each try one forbidden shape and must **not compile**: a
//! verdict built from the store side and a verdict applied twice. `tests/trust_verdict_ui/pass`
//! holds the permitted shape, the control: decide from a read, then apply.

#[test]
fn the_store_applies_a_verdict_and_never_makes_one() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/trust_verdict_ui/pass/*.rs");
    ui.compile_fail("tests/trust_verdict_ui/fail/*.rs");
}
