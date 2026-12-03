// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the seals of `pigeon-sdk`, seen from the crate that holds the adapters
//! (ADR 0028 section 2.4). This crate is an outside crate to the sdk like any other, so what it
//! cannot build or name, no front end can.
//!
//! `tests/ui/fail/*.rs` each try one forbidden shape and must **not compile**:
//!
//! - the three permits (`SendPermit`, `PreActivationPermit`, `ViaClient`) made by hand (E0451,
//!   private fields), and the constructor of a `SendPermit` that checks nothing (E0624);
//! - the `IntroSigner` made by hand (E0451), the two signer accessors of `Profile` (E0624) and the
//!   holder of the device key named by its path (E0603);
//! - the intro calls of a message: an intro sent to raw account bytes and a device number, an intro
//!   call on a class U connection, and the private steps of a send (the ticket and the put).
//!
//! The expected compiler output sits in the `.stderr` next to each file, so a file that stops
//! compiling for another reason (a typo, a renamed item) is also caught. `tests/ui/pass/*.rs` is the
//! negative control: the same imports and the permitted call shapes compile.
//!
//! The probes do not show that a `test-support` item is absent: trybuild passes that feature on.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-libp2p-client --test permits_ui`
//! and review the diff: every file must still complain about the shape named by its file name.

#[test]
fn no_permit_and_no_signer_of_the_sdk_is_made_from_the_adapter_crate() {
    // One `TestCases` per kind: a run that holds only compile-fail files is one nested build.
    trybuild::TestCases::new().compile_fail("tests/ui/fail/*.rs");
    trybuild::TestCases::new().pass("tests/ui/pass/*.rs");
}
