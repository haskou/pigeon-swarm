// SPDX-License-Identifier: AGPL-3.0-only
//! Stable public API and event stream.
//!
//! Skeleton slice (PS-016): [`Messenger`] publishes an inbox on a node and
//! sends an end-to-end encrypted message to a contact card; [`Receiver`] reads
//! the inbox. The domain rules live in `pigeon-core`; this crate adds the
//! network:
//!
//! - [`device`]: the account of a device, opened with the `registration_id` that
//!   its `DeviceState` keeps (spec §3.2);
//! - `mailbox_auth`: the one device authentication key that registers and reads
//!   every mailbox (spec §3.2);
//! - [`port`]: the two traits the messenger needs from a node connection;
//! - [`libp2p_node`]: the adapter that speaks `/pigeon/mailbox/0` over libp2p;
//! - [`mailbox_codec`]: the request-response framing used by that adapter.
//!
//! Module graph, without cycles: [`error`] ← [`port`] ← [`messenger`];
//! [`mailbox_codec`] ← [`libp2p_node`] (which implements [`port`]).

#![deny(missing_docs)]

pub mod device;
pub mod error;
pub mod libp2p_node;
pub(crate) mod mailbox_auth;
pub mod mailbox_codec;
pub mod messenger;
pub mod port;

pub use libp2p_node::Libp2pConnector;
pub use messenger::{Messenger, Receiver};
pub use pigeon_core::{account::Account, contact::ContactCard};
pub use pigeon_crypto::registration_id::RegistrationId;
pub use pigeon_store::device_state::DeviceState;
