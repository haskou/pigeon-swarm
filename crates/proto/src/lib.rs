// SPDX-License-Identifier: AGPL-3.0-only
//! Versioned network types (protobuf via `prost`), shared by node and client.
//! Every type that arrives from the network is size-checked here, before any
//! other code sees it (spec section 4.5).
//!
//! Modules: [`crockford`], the base32 symbol codec of the linking code, the
//! device fingerprint and the invitation text; [`address_class`], the
//! addresses no node address list may carry; [`invitation`], the public
//! invitation of the first-contact bootstrap; [`mailbox_id`] and
//! [`challenge`] (over the crate-private `limits` and `error`, no cycle);
//! [`identity_records`], the records of spec section 3.1, their domains and
//! signed bytes; [`handle_entry`], the username record of spec section 3.6.4;
//! [`directory`], `/pigeon/directory/0`
//! (ADR 0014); [`intro`], the intro queue bounds a node and a client share;
//! [`mailbox_v1`], `/pigeon/mailbox/1`, the only mailbox protocol
//! (ADR 0021 section 2.12); [`one_body`], the one-canonical-body check of a
//! `oneof` envelope; [`session_binding`], the CB1 statement (ADR 0011 section
//! 2.6); [`network_access`], the statement of a `ProveAccess` (ADR 0039 section
//! 2.1); [`object_manifest`], the manifest and the block arithmetic of a large
//! object (ADR 0009 section 2.1); [`block_protocol`], the requests and answers of
//! `/pigeon/blocks/1` (ADR 0009 section 2.9); [`member_file`], the records of an
//! account that joins a private network (ADR 0038 section 2.2);
//! [`member_forwarding`], the frames of `/pigeon/member-forwarding/1` (ADR 0040
//! section 2.4);
//! [`payload_envelope`] (ADR 0012 section 10.2 row V21);
//! [`signing_domain`], a domain typed with the kind of the key that signs it; and
//! `signing_domains` (tests only), the registry check that no two signing
//! domains are equal or prefix-related, across every signing key: the device
//! auth key, the account identity key, the node key, the mailbox key and the
//! mailbox write key (ADR 0001 section 2.3, A4). The module graph: ADR
//! 0011 section 2.6.8, `crates/proto/src/lib.rs`.

pub mod address_class;
pub mod block_protocol;
pub mod challenge;
pub mod crockford;
pub mod directory;
mod error;
pub mod handle_entry;
pub mod identity_records;
pub mod intro;
pub mod invitation;
mod limits;
pub mod mailbox_id;
pub mod mailbox_v1;
pub mod member_file;
pub mod member_forwarding;
pub mod network_access;
pub mod object_manifest;
pub mod one_body;
pub mod payload_envelope;
pub mod session_binding;
pub mod signing_domain;
#[cfg(test)]
mod signing_domains;
