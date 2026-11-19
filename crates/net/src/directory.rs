// SPDX-License-Identifier: AGPL-3.0-only
//! `/pigeon/directory/0`: the wire layer of the directory protocol (ADR 0014
//! sections 2.1, 2.2, 2.5 steps 1 and 2 and 2.8, card PS-353).
//!
//! One request and one response per stream, as `/pigeon/mailbox/0`. This
//! module turns untrusted bytes into typed values and typed values into
//! canonical bytes, and nothing more:
//!
//! - **Size before parsing.** Every decoder checks the stream cap of 64 KiB and
//!   the cap of the kind of message, chosen from the first byte, before protobuf
//!   sees the input ([`request_cap`], [`response_cap`]).
//! - **One value, one encoding.** A message is accepted only if it re-encodes to
//!   exactly the received bytes.
//! - **No policy.** Which request is served, how fast, and what a store
//!   answers belongs to the node (`pigeon-node`); no key is checked for form
//!   and no signature is verified here (ADR 0004).
//!
//! [`codec`] carries these messages over `libp2p`: one codec for the node
//! side and one for the client side, both on this wire layer (PS-161). The node
//! side reserves the bytes of a request and of its answer from a
//! [`ByteBudget`](crate::budget::ByteBudget) (ADR 0021 section 2.14).

pub mod codec;

mod caps;
mod error;
mod held;
mod kind;
mod request;
mod response;

#[cfg(test)]
mod tests;

pub use caps::{request_cap, response_cap};
pub use error::{DirectoryWireError, WireField};
pub use kind::RecordKind;
pub use pigeon_proto::directory::limits::{
    MAX_DIRECTORY_MESSAGE_BYTES, MAX_FETCH_BUNDLE_RESPONSE_BYTES, MAX_FETCH_REQUEST_BYTES,
    MAX_RECORD_FIELD_BYTES, MAX_SMALL_RESPONSE_BYTES, fits_record_field,
};
pub use request::DirectoryRequest;
pub use response::{DirectoryResponse, ErrorCode};

/// The protocol id of the directory protocol (ADR 0014 section 2.1). The
/// version is the protocol id (ADR 0012 V10): additive fields only inside a
/// version.
pub const PROTOCOL_NAME: &str = "/pigeon/directory/0";
