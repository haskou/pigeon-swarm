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
//!
//! `tests/request_eviction_ui/fail/*.rs` does the same for the `EvictionToken` of the message
//! requests: the store applies a token that core decided and never builds one, and applies it once.
//! `tests/base_key_room_ui/fail/*.rs` does the same for the `BaseKeyRoom` of the per-account
//! lists of seen base keys.
//!
//! `tests/stored_row_ui/fail/*.rs` does the same for the `StoredRowReader` of `pigeon-crypto`
//! (ADR 0011 section 2.6): a stored session row becomes an `ExportedSessionRecord` only inside a
//! read that crypto started, through the reader crypto lends to that read, once; no crate outside
//! crypto makes a reader, a record from bytes or an import of a record it holds.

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

#[test]
fn the_store_lists_a_base_key_from_a_decided_room_and_never_makes_one() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/base_key_room_ui/pass/*.rs");
    ui.compile_fail("tests/base_key_room_ui/fail/*.rs");
}

#[test]
fn the_store_evicts_a_request_from_a_decided_token_and_never_makes_one() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/request_eviction_ui/pass/*.rs");
    ui.compile_fail("tests/request_eviction_ui/fail/*.rs");
}

#[test]
fn a_stored_row_becomes_a_record_only_inside_a_read_that_crypto_started() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/stored_row_ui/pass/*.rs");
    ui.compile_fail("tests/stored_row_ui/fail/*.rs");
}
