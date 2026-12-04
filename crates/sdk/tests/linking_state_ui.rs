// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of what the SDK keeps inside the crate, seen from outside it. Each file of
//! `tests/ui/fail/*.rs` tries one forbidden shape and must **not compile**; the expected compiler
//! output sits in the `.stderr` next to it, so a file that fails for another reason is also caught.
//! `tests/ui/pass/*.rs` are the controls: the permitted shapes compile, so no failure is the harness.
//!
//! The families, named by the file prefix of each case:
//! - the one linking state per profile (ADR 0025 section 2.8.4, rule A1) and the confirmed offer
//!   (E8): no reader or `Messenger` takes a state from the caller;
//! - the keys of the profile: the vault, the parts of a provisioning, the received grants and every
//!   function that takes or hands out a key, a seed or a write grant are crate-private; no
//!   key-bearing value crosses the public surface (spec section 3.2, "Revoking a device");
//! - the seals of ADR 0028 section 2.4 that no outside crate can name: the `IntroSigner` has no
//!   `Clone`, `Copy`, `Debug`, `Display`, `Default` or serde impl, an `OwnIntroQueue` is not made by
//!   hand, a `MonotonicClock` is not implemented outside `pigeon-platform`;
//! - the rotation token (`RoundVerdict`, `DueRound`) and the proof of a fetched list;
//! - the types of the lower crates that the SDK replaces by its own (ADR 0004 section 3);
//! - the classes of what crosses the channel of the owned handle (ADR 0028 section 2.9), including
//!   `GatePassword` and `LinkingCodeText` as secret only.
//!
//! The permits, the `IntroSigner` made by hand, the two signer accessors of `Profile`, the intro
//! calls on a class U connection and the private steps of a send are probed once, from
//! `pigeon-libp2p-client` (`tests/permits_ui.rs`).
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-sdk --test linking_state_ui`
//! and review the diff: every file must still complain about the shape named by its file name.

#[test]
fn no_caller_supplies_a_linking_state_and_no_confirmed_reply_is_sealed_without_r3() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}
