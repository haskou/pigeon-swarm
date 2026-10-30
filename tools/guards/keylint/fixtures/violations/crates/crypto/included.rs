// SPDX-License-Identifier: AGPL-3.0-only
//! A file outside `src/keys` that the adapter pulls in with `#[path]`: it is outside code.

pub fn included_leak() -> libsignal_core::curve::PublicKey { libsignal_core::curve::PublicKey([5; 33]) } //~ KEY
