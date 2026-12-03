// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the one linking state per profile (ADR 0025 section 2.8.4, rule A1)
//! and of what the SDK keeps inside the crate.
//!
//! `tests/ui/fail/*.rs` each try one forbidden shape and must **not compile**:
//!
//! - a reader of the own mailbox (`Receiver::poll`, `Receiver::receive`,
//!   `ProfileInbox::open_or_link`) or a `Messenger` that takes a linking state
//!   from the caller, and a caller that makes a state of its own
//!   (`ExistingDevice`, `OwnLinking`), so a fresh state with nothing pending
//!   cannot be put in front of the reader (rule A1);
//! - a `Messenger` is made over a `Profile` and nothing else: one made from the handle
//!   `DeviceAccount` or from a core account does not compile, so no messenger can send
//!   without the sessions table, the provenance byte and the linking state of the profile
//!   (`messenger_without_a_profile_cannot_send`);
//! - the vault, the parts of a provisioning and of a reply, the received grants and every
//!   function that takes or hands out a key, a seed or a write grant: private to the crate, one
//!   case per path (E0603 for a module or an item, E0624 for a method, `*_is_crate_private`);
//!   the `FreshDeviceList` token of rule R3 is not made by hand;
//! - an impl of `MonotonicClock` outside `pigeon-platform` (E0277), the marker
//!   of its seal named from outside (E0603) and a generic wrapper over a real
//!   clock (E0277), so a clock that stops while the device is suspended has no
//!   way into a deadline;
//! - the intro calls of a message: an intro sent to raw account bytes and a
//!   device number instead of a `RemoteDevice`, an `OwnIntroQueue` made by hand
//!   (private fields), one that is formatted or cloned (no `Debug`, no
//!   `Clone`), an intro call on a class U connection (`IntroNode` is class N
//!   only) and the two private steps of a send, the ticket and the put, called
//!   from outside (no ticket in the send API; `IntroTicket` is `Copy`, so
//!   privacy and not a move is what stops a reuse).
//! - no key-bearing value crosses the public surface (spec section 3.2,
//!   "Revoking a device": the gate is in the SDK operation, so a front end must
//!   not hold what signs without it): the core account is not exported, a
//!   profile and an accepted provisioning give no account and no seed, the
//!   handle `DeviceAccount` and the `ProvisionedSeed` of a drafter give no key,
//!   no seed and no core account, are not formatted or cloned, and every
//!   operation that took a core account takes the handle.
//! - the proof that a verified answer fetched a device list (`VerifiedListFetch`,
//!   which `ListsFetched::record` takes): made by hand (private field), with
//!   `Default`, cloned, formatted, and spent twice (consumed by value, not
//!   `Copy`). This proves the outside-crate half only; the in-crate half is
//!   rustc privacy of the modifier-free field and constructor in
//!   `device_send/first_send.rs`, checked in review (every constructor call
//!   sits under `first_send.rs`, and `Resolved` is built by a literal only in
//!   `resolve.rs`).
//! - the yes to the check code of a linking offer is held by a type (spec
//!   section 3.2, step 2; section 3.8.6, E8): a
//!   `ConfirmedOffer` made by hand (`confirmed_offer_made_by_hand`, private
//!   fields) and an unconfirmed `LinkingOffer` given to `send_linking`
//!   (`unconfirmed_offer_cannot_be_sent`) do not compile; the in-crate
//!   half is rustc privacy, checked in review
//!   (`rg -n "ConfirmedOffer \{" crates/sdk/src` shows the literal of
//!   `into_confirmed` and the destructure of `send` only).
//! - the sealed signer of the intro proofs (ADR 0028 section 2.4):
//!   the device key of an `OwnIntroQueue` (`auth_key`) and its `IntroSigner`
//!   (`intro_signer`) are not reachable from outside the crate (E0624), an
//!   `IntroSigner` is not made by hand (E0451) and implements no `Clone`, `Copy`,
//!   `Debug`, `Display`, `Default`, `Serialize` or `Deserialize` (E0277); the
//!   compiling control is `pass/intro_signer_names_the_type.rs`.
//! - the write token of the rotation rounds and the handle of a sealed round (ADR 0028 section
//!   2.6): a `RoundVerdict` and a `DueRound` made by hand (E0451, private fields) and neither is
//!   `Deserialize` (E0277); the compiling control is `pass/round_verdict_is_decided_then_applied.rs`.
//! - the types of the lower crates that the SDK replaces by a type of its own (ADR 0004 section 3,
//!   rows `pigeon-sdk` -> `pigeon-crypto` and `pigeon-sdk` -> `pigeon-proto`): one function per type
//!   returns the SDK value as the lower one (E0308 each, `sdk_types_are_not_the_lower_types`), so a
//!   re-export, a rename, a glob or an alias of the lower type turns its function into a compiling
//!   one; the device state of `pigeon-store` is held by `device_state_is_not_exported_by_the_sdk`.
//!   The lower error inside a cause of an SDK error is private (E0616,
//!   `cause_lends_no_lower_error`).
//!
//! The expected compiler output sits in the `.stderr` next to each file, so a
//! file that stops compiling for another reason (a typo, a missing import) is
//! also caught. `tests/ui/pass/*.rs` is the negative control: the same imports
//! and the permitted call shapes compile, so the failures above cannot be the
//! harness.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-sdk --test linking_state_ui`
//! and review the diff: every file must still complain about the shape named by
//! its file name.

#[test]
fn no_caller_supplies_a_linking_state_and_no_confirmed_reply_is_sealed_without_r3() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}
