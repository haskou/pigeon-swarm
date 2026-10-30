// SPDX-License-Identifier: AGPL-3.0-only
// Tokens pulled into the adapter with include!, from a file outside it.

pub fn included_tokens_leak() -> Option<libsignal_core::curve::KeyPair> { None } //~ KEY
