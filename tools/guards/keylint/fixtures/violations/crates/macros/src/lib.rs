// SPDX-License-Identifier: AGPL-3.0-only
//! A macro from another member: its expansion is external-macro code for the member that uses it.

/// Parses a key through the libsignal stand-in.
#[macro_export]
macro_rules! parse_key {
    ($bytes:expr) => {
        ::libsignal_core::curve::PublicKey::deserialize($bytes)
    };
}

/// An outside macro that expands to a number: the definition-site rule judges where it comes from, not what it expands to.
#[macro_export]
macro_rules! smuggle {
    () => {
        7_u8
    };
}
