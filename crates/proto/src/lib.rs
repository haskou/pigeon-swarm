// SPDX-License-Identifier: AGPL-3.0-only
//! Versioned network types (protobuf via `prost`), shared by node and client.
//!
//! Every type that arrives from the network is size-checked here, before any
//! other code sees it (spec §4.5 and the handbook rule "everything from the
//! network is validated against size limits before processing").
//!
//! Module graph, without cycles: `limits` ← `error` ← [`mailbox_id`] ←
//! [`challenge`]. `limits` and `error` are crate-private; their items are public
//! through re-exports in [`mailbox_id`] and [`challenge`]. [`mailbox_id`] holds
//! the shared [`mailbox_id::MailboxId`], its length and the
//! [`mailbox_id::ProtoError`] of a wrong length. The retired protocol
//! `/pigeon/mailbox/0` has no module left (ADR 0021 §2.12).
//!
//! [`identity_records`] holds the identity records of spec §3.1 (`IdentityDoc`,
//! `DeviceList`, `Profile`): their signing domains, the canonical bytes the
//! identity signs and their protobuf form. It depends on nothing else in the
//! crate.
//!
//! [`directory`] holds the messages of `/pigeon/directory/0` that a device
//! signs with its authentication key (ADR 0014: the static device bundle and
//! the one-time prekey batch), their signing domains and caps, and the wire
//! layer of the whole protocol: the typed requests and responses, the size cap
//! of each kind of message and the canonical-form rule (`pigeon-net` carries
//! them over `libp2p`). It depends only on [`identity_records`] for the shared
//! lengths and on [`one_body`].
//!
//! [`mailbox_v1`] holds the wire types of `/pigeon/mailbox/1` (ADR 0021 §2.12),
//! the only mailbox protocol: the registration record, the write proof,
//! challenges with a purpose and the intro requests. It depends only on the
//! shared modules.
//!
//! [`one_body`] holds the check, run before protobuf reads anything, that a
//! `oneof` envelope is one canonical body field. It is shared by the
//! `/pigeon/mailbox/1` request decoder and the `/pigeon/directory/0` decoders
//! of [`directory`] and depends on nothing in the crate.
//!
//! [`session_binding`] holds the CB1 session binding statement (ADR 0011 §2.6): the
//! signing domain and the 190 bytes the initiating device signs.
//!
//! [`payload_envelope`] holds the versioned payload envelope (spec §8 seam 1,
//! ADR 0012 row V21): the version byte, the kind of each entry, the size limit
//! and the one canonical layout, checked before any body is read. It depends on
//! nothing else in the crate.
//!
//! `signing_domains` (tests only) is the registry of the domain prefixes signed
//! with the device auth key and checks that no two are prefix-related (ADR 0001
//! §2.3, addendum A4).

pub mod challenge;
pub mod directory;
mod error;
pub mod identity_records;
mod limits;
pub mod mailbox_id;
pub mod mailbox_v1;
pub mod one_body;
pub mod payload_envelope;
pub mod session_binding;
#[cfg(test)]
mod signing_domains;
