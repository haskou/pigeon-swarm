// SPDX-License-Identifier: AGPL-3.0-only
//! The networks of the node as its clients reach them (ADR 0038): one connection
//! serves one network, each network has a set of stores of its own, and a network
//! that is not there is answered by one more set, which is always empty.
//!
//! - `scope`: which network each connection is in.
//! - `need`: what a request needs of its connection, by matches with no
//!   catch-all arm.
//! - [`ClientNetworks`]: the sets, and the set that answers a request.
//! - `opening` and `files`: the folders at start. `health`: a set that meets a
//!   damaged file while the node runs.
//! - `floor`: the moment a refusal leaves.

mod files;
mod floor;
mod health;
mod need;
mod opening;
mod scope;
mod sets;
mod watched_store;

pub use files::{EMPTY_SET_FOLDER, FolderError, NETWORKS_FOLDER};
pub use floor::PRIVATE_REFUSAL_FLOOR;
#[cfg(test)]
pub(crate) use floor::tests::STEPS;
pub(crate) use floor::{Answered, Floor, refusal_leaves_at};
pub use health::SetHealth;
pub use opening::{NetworksError, open_networks};
pub(crate) use scope::{ConnectionScopes, Scope};
pub(crate) use sets::Route;
pub use sets::{ClientNetworks, NetworkSet};
