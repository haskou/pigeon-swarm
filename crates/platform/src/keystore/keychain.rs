// SPDX-License-Identifier: AGPL-3.0-only
//! The Keychain adapter of the T1 tier on macOS (ADR 0008 section 2.7; spec section 3.15.5): it
//! stores the 32-byte value `crypto` made as a generic password of the pinned login keychain of
//! the effective user and returns it. Every foreign call is a safe typed function of the leaf
//! `pigeon-macos` (ADR 0004 section 15), made in `calls`; every decision is here. Nothing here
//! derives or encrypts (ADR 0004 section 2 rule 2).
//!
//! The pure parts compile under `cfg(any(test, target_os = "macos"))`, so the Linux tests run
//! them: the boot tag of a name ([`boot`]), the error table ([`classify`]), the bounds of an
//! operation ([`worker`]) and the operations over the calls of [`seam`] ([`driver`]). The T1
//! name is the codec of both adapters (`keystore/t1_name.rs`), and the verdicts of the mark and
//! the witness are theirs too (`keystore/t1_verdicts.rs`). Built; the item rules have run on a
//! real Mac, and the unlock, lock and upgrade paths have not yet run against a real login
//! Keychain (ADR 0008 section 2.3, rule 7 (b)).

mod boot;
#[cfg(target_os = "macos")]
mod calls;
mod classify;
mod driver;
#[cfg(test)]
mod mac_tests;
mod seam;
mod worker;

#[cfg(target_os = "macos")]
pub(super) use self::calls::{
    available, boot_of_t1_name, create, prepare_locator, raw_output, remove,
};
pub(super) use self::worker::OPERATION_DEADLINE;
