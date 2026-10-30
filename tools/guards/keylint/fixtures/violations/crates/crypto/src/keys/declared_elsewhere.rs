// SPDX-License-Identifier: AGPL-3.0-only
//! A file inside `src/keys` that a module outside the adapter declares with `#[path]`: the module
//! decides, so this is outside code even though the file lies in the adapter folder.

pub fn declared_elsewhere() -> Option<libsignal_core::curve::KeyPair> { None } //~ KEY
