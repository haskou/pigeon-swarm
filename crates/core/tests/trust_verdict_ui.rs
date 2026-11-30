// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the trust verdict (spec section 3.2, "Verification"; ADR 0028 section
//! 2.6): `TrustVerdict` is a token only `contacts::trust::decide` makes, so the store applies a
//! decision and never builds one.
//!
//! `tests/trust_verdict_ui/fail/*.rs` each try one forbidden shape and must **not
//! compile**: a verdict with `Default`, and a cloned verdict. The shape of a
//! verdict made by hand (private fields) is held by the store and sdk probes.
//! `tests/trust_verdict_ui/pass` holds the permitted shape, the control: a
//! verdict from `decide`, read through its accessors.

#[test]
fn a_trust_verdict_is_made_by_decide_and_nothing_else() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/trust_verdict_ui/pass/*.rs");
    ui.compile_fail("tests/trust_verdict_ui/fail/*.rs");
}
