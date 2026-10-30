// SPDX-License-Identifier: AGPL-3.0-only
//! A `keys` folder next to the library root of the wrong package: not the adapter.

pub fn held() -> Option<libsignal_core::curve::KeyPair> { None } //~ KEY
