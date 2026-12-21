// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the verdict tokens of core (spec section 3.2, "Verification", and section
//! 4.5.7, rotation rounds; ADR 0028 section 2.6): `TrustVerdict`, `RoundVerdict` and `DueRound`
//! are values only the rules make, so the store applies a decision and never builds one.
//!
//! `tests/trust_verdict_ui/fail/*.rs` and `tests/rotation_verdict_ui/fail/*.rs` each try one
//! forbidden shape and must **not compile**: a verdict or a round with `Default`, a cloned one, a
//! round completed twice. The shape of a value made by hand (private fields) is held by the store
//! and sdk probes. The `pass` folders hold the permitted shapes, the controls: a verdict from its
//! rule, read through its accessors.
//!
//! `tests/request_eviction_ui/fail/*.rs` does the same for the `EvictionToken` of the message
//! requests (ADR 0028 section 2.6): no `Default`, no `Clone`, not built by hand, used once.
//! `tests/base_key_room_ui/fail/*.rs` does the same for the `BaseKeyRoom` of the per-account
//! lists of seen base keys (ADR 0014 section 2.6.2).
//!
//! `tests/own_list_grant_ui/fail/*.rs` holds the pairing of a listing unit with the changes of
//! the act that minted it (ADR 0028 section 2.2 rule 2): a password unit beside a recovery change,
//! and a recovery variant of the password changes, do not compile.

#[test]
fn a_trust_verdict_is_made_by_decide_and_nothing_else() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/trust_verdict_ui/pass/*.rs");
    ui.compile_fail("tests/trust_verdict_ui/fail/*.rs");
}

#[test]
fn a_round_verdict_and_a_due_round_are_made_by_the_rotation_rules_and_nothing_else() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/rotation_verdict_ui/pass/*.rs");
    ui.compile_fail("tests/rotation_verdict_ui/fail/*.rs");
}

#[test]
fn a_base_key_room_is_made_by_base_key_room_and_nothing_else() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/base_key_room_ui/pass/*.rs");
    ui.compile_fail("tests/base_key_room_ui/fail/*.rs");
}

#[test]
fn an_eviction_token_is_made_by_admit_and_nothing_else() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/request_eviction_ui/pass/*.rs");
    ui.compile_fail("tests/request_eviction_ui/fail/*.rs");
}

#[test]
fn a_listing_unit_signs_only_the_changes_of_the_act_that_minted_it() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/own_list_grant_ui/pass/*.rs");
    ui.compile_fail("tests/own_list_grant_ui/fail/*.rs");
}
