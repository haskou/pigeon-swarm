// SPDX-License-Identifier: AGPL-3.0-only
//! The node side of `/pigeon/directory/0` (ADR 0014, card PS-353): the service
//! that turns a request into a call on the record stores, the mapping of every
//! store outcome to a wire answer, and the start-up helper that opens the
//! stores. The `libp2p` codec that reads a stream up to the cap of the message
//! it carries lives once in `pigeon_net::directory::codec`, shared with the
//! client (PS-161); the node uses its
//! [`DirectoryCodec`](pigeon_net::directory::codec::DirectoryCodec) side.
//!
//! - `pigeon_net::directory::codec`: reads a stream up to the cap of the
//!   message it carries.
//! - [`service`]: **every record that arrives on this protocol is a client
//!   submission** (ADR 0014 section 2.4): an `IdentityDoc` goes through
//!   `publish_from_client`, which applies the owner's admission policy to a
//!   first document. The intake that skips the policy (`publish`) is for
//!   records admitted elsewhere, arriving by replication or by a bridge
//!   (open point O6, not built here); this protocol has no way to reach it and
//!   no field of a request selects it.
//! - [`answer`]: one function per kind of store outcome, each variant to one
//!   wire answer.
//! - [`publish_shares`]: the share of publish requests one source prefix may have
//!   in flight (PS-399): the type that admits a request, and the one thing the
//!   service handles.
//! - [`stores`]: opens the four stores on the one database file.

pub mod answer;
pub mod publish_shares;
pub mod service;
pub mod stores;

#[cfg(test)]
mod answer_tests;
#[cfg(test)]
mod existence_tests;
#[cfg(test)]
mod gate_tests;
#[cfg(test)]
mod service_tests;
#[cfg(test)]
mod share_tests;
#[cfg(test)]
mod stores_tests;
#[cfg(test)]
pub(crate) mod test_support;

pub use publish_shares::{
    Admitted, AdmittedRequest, DEFAULT_PUBLISHES_PER_PREFIX, PublishShareError, PublishShares,
    ShareHold, publish_share,
};
pub use service::{DirectoryService, Requester};
pub use stores::{DIRECTORY_DB_FILE, DirectoryOpenError, DirectoryStores};
