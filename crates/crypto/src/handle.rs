// SPDX-License-Identifier: AGPL-3.0-only
//! The username (handle) rules that a node and a client both run (spec 3.6.3
//! and 3.6.4): the name validator in [`name`] and the suffix and the two index
//! keys in [`index_key`]. They sit in `pigeon-crypto` because the node runs
//! them and cannot reach `pigeon-core`, and the index keys need SHA-256.
//!
//! The signed record itself, its refusal order and its signer are in
//! [`crate::identity_records::handle_entry`], beside the other records the
//! identity keys sign.

pub mod index_key;
pub mod name;
