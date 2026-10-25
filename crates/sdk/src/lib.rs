// SPDX-License-Identifier: AGPL-3.0-only
//! Stable public API and event stream.
//!
//! Skeleton slice (PS-016): [`Messenger`] publishes an inbox on a node and
//! sends an end-to-end encrypted message to a contact card; [`Receiver`] reads
//! the inbox. The domain rules live in `pigeon-core`; this crate adds the
//! network:
//!
//! - [`contacts`]: a contact with the signed records the profile last accepted,
//!   verified again on load and handed to [`peer`] as its pins (PS-446);
//! - [`device`]: the account of a device, opened with the `registration_id` that
//!   its `DeviceState` keeps (spec §3.2);
//! - `mailbox_auth`: the one device authentication key that registers and reads
//!   every mailbox (spec §3.2);
//! - [`profile`]: the profile of a device on disk, opened with the local password
//!   (spec §3.3), which yields its `DeviceState`;
//!   `Profile::inbox` yields a `ProfileInbox`, whose `open` (PS-482, replacing
//!   `open_from_device`) opens every blob of the device-bound path: a first
//!   message carries the sender's signed records and its session binding, `open`
//!   verifies them with no node lookup, stores the sender as a contact and spends
//!   the one-time prekey in one database transaction, and only then returns the
//!   plaintext (ADR 0011 section 2.6). `ReceiveError` gained `Records` and
//!   `NoActiveHolder` for that;
//! - [`port`]: the traits the use cases need from a node connection (mailbox
//!   and directory);
//! - `transport`: one authenticated `libp2p` connection, shared by the adapters;
//! - [`libp2p_node`]: the adapter that speaks `/pigeon/mailbox/0` over libp2p;
//! - [`mailbox_codec`]: the request-response framing used by that adapter;
//! - [`directory_node`] and [`directory_codec`]: the same for
//!   `/pigeon/directory/0` (ADR 0014), on the wire types of `pigeon-net`;
//! - [`directory`]: typed calls of that protocol;
//! - [`identity`]: create an identity, show its seed once, publish its records
//!   and prekeys (flow F01);
//! - [`peer`]: fetch the records and the bundle of a peer device and verify
//!   them, the first step of a session with it.
//!
//! Module graph, without cycles: [`error`] ← [`port`] ← [`messenger`];
//! [`mailbox_codec`] ← [`libp2p_node`] and [`directory_codec`] ←
//! [`directory_node`] (which implement [`port`]) ← `transport`;
//! [`port`] ← [`directory`] ← {[`identity`], [`peer`]}.

#![deny(missing_docs)]

pub mod contacts;
pub mod device;
pub mod directory;
pub mod directory_codec;
pub mod directory_node;
pub mod error;
pub mod identity;
pub mod libp2p_node;
pub(crate) mod mailbox_auth;
pub mod mailbox_codec;
pub mod messenger;
pub mod peer;
pub mod port;
pub mod profile;
#[cfg(test)]
mod scripted;
pub(crate) mod transport;

pub use contacts::StoredContact;
pub use identity::{
    Confirmation, ConfirmedIdentity, DeviceIdentity, PendingIdentity, PublishRequest, Published,
    begin_identity,
};
pub use libp2p_node::Libp2pConnector;
pub use messenger::{Messenger, Receiver};
pub use peer::{HeldDeviceList, HeldIdentityDoc, PeerPins, ResolvedPeer, resolve_peer};
pub use pigeon_core::{account::Account, contact::ContactCard};
pub use pigeon_crypto::creation::{GROUP_COUNT as SEED_GROUP_COUNT, GROUP_LEN as SEED_GROUP_LEN};
pub use pigeon_crypto::registration_id::RegistrationId;
pub use pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;
pub use pigeon_store::device_state::DeviceState;
pub use profile::{Profile, ProfileError};
