// SPDX-License-Identifier: AGPL-3.0-only
// A re-export of the whole libsignal crate under another name.
// expect: crate `sig` from private dependency 'libsignal_protocol' is re-exported
pub use libsignal_protocol as sig;
