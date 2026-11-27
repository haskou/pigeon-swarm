// SPDX-License-Identifier: AGPL-3.0-only
//! Code that exists only in the release profile (PS-796 criterion 15). No dev-profile run compiles it, so
//! only the release passes of the plan can report it: a line marked `KEY-RELEASE` is reported by the
//! release run and by no other.

use libsignal_core::curve::{KeyPair, PublicKey};

#[cfg(not(debug_assertions))]
pub fn release_only_signature(_key: PublicKey) {} //~ KEY-RELEASE

#[cfg(not(debug_assertions))]
pub fn release_only_body() -> usize {
    let _pair: Option<KeyPair> = None; //~ KEY-RELEASE
    0
}
