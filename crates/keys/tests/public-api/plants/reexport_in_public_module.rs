// SPDX-License-Identifier: AGPL-3.0-only
// A re-export inside a public module of the crate.
// expect: struct `PublicKey` from private dependency 'libsignal_core' is re-exported
/// Holds the planted re-export.
pub mod nested {
    pub use libsignal_protocol::PublicKey;
}
