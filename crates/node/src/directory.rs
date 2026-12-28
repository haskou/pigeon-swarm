// SPDX-License-Identifier: AGPL-3.0-only
//! The node side of `/pigeon/directory/0` (ADR 0014): the service that turns a request
//! into a call on the record stores, the mapping of every store outcome to a wire
//! answer, and the start-up helper that opens the stores. The `libp2p` codec lives
//! once in `pigeon_net::directory::codec`, shared with the client.
//!
//! - [`service`]: **every record that arrives on this protocol is a client
//!   submission** (ADR 0014 section 2.4): an `IdentityDoc` goes through
//!   `publish_from_client`, which applies the owner's admission policy. The intake
//!   that skips the policy (`publish`) is for records admitted elsewhere; no field of
//!   a request selects it.
//! - [`answer`]: one function per kind of store outcome, each variant to one answer.
//! - [`publish_shares`]: the share of publishes one source prefix may have in flight.
//! - [`stores`]: opens the four stores on the one database file, with the one verification
//!   gate of the node (owner, charter and gate type).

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
mod handle_service_tests;
#[cfg(test)]
mod service_tests;
#[cfg(test)]
mod share_tests;
#[cfg(test)]
mod stores_tests;
#[cfg(test)]
pub(crate) mod test_support;

pub use publish_shares::{
    Admitted, AdmittedRequest, DEFAULT_PUBLISHES_PER_PREFIX, PublishLimits, PublishShareError,
    PublishShares, ShareHold, publish_share,
};
pub use service::{DirectoryService, Requester};
pub(crate) use stores::open_member_register;
pub use stores::{
    DIRECTORY_DB_FILE, DirectoryCharter, DirectoryGate, DirectoryOpenError, DirectoryStores,
    NodeGate,
};
