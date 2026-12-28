// SPDX-License-Identifier: AGPL-3.0-only
//! The signature of the running program: whether it is an Apple-issued one (ADR 0004 section 15
//! item 10). The system keeps a Keychain item for the later builds of such a program only. It ties
//! the item of a build with another signature to that one build, and it puts the items of all
//! programs with no signature together.
//!
//! The leaf decides nothing: the answer is the status of the call that refused, as it came, and
//! the caller has the table. On macOS the function is `check_own_signature`.

#[cfg(target_os = "macos")]
pub use crate::sys::signature::check_own_signature;
