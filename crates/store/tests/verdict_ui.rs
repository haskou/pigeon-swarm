// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the records that apply a verdict of core (spec section 3.2,
//! "Verification", and section 4.5.7, rotation rounds; ADR 0028 section 2.6): the store applies a
//! `TrustVerdict` or a `RoundVerdict` that the rules of core made and never builds one, and a
//! verdict is consumed by the one write it decides.
//!
//! `tests/trust_verdict_ui/fail/*.rs` and `tests/rotation_verdict_ui/fail/*.rs` each try one
//! forbidden shape and must **not compile**: a verdict or a round built from the store side and a
//! verdict applied twice. The `pass` folders hold the permitted shapes, the controls: read,
//! decide, then apply.

#[test]
fn the_store_applies_a_verdict_and_never_makes_one() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/trust_verdict_ui/pass/*.rs");
    ui.compile_fail("tests/trust_verdict_ui/fail/*.rs");
}

#[test]
fn the_rotation_record_applies_a_round_verdict_and_never_makes_one() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/rotation_verdict_ui/pass/*.rs");
    ui.compile_fail("tests/rotation_verdict_ui/fail/*.rs");
}
