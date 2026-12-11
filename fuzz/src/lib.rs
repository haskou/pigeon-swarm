// SPDX-License-Identifier: AGPL-3.0-only
//! The fuzz harness of the Secret Service reply path of the T1 adapter (ADR 0008 sections 2.3, 2.7
//! and 2.10) and of the decoders of network and other-device input ([`decoders`]); both in
//! `docs/security/fuzzing.md`.
//!
//! Two targets of the reply path share this library:
//! - `zbus_message` feeds bytes to the one parser the adapter's socket reader calls on every frame
//!   ([`frame::decode`]), then decodes the body with every reply type of the adapter
//!   ([`message_target`]);
//! - `secret_service_reply` drives the real adapter, through its public port only
//!   (`os_keychain_source`), against a fake bus of this crate that answers honestly up to one step and
//!   then sends the fuzzer's bytes ([`reply_target`], [`fake_bus`]).
//!
//! The harness opens no zbus connection of its own: the adapter is the only client. Every oracle reads
//! what the fake bus sent and what the client sent back ([`transcript`]), never a seam of the adapter.
//! A breached oracle panics on the fuzzing thread with its severity in the message ([`breach`]); the
//! panic hook of libFuzzer turns it into an abort and an artifact. Only a panic at a row of
//! [`known_panics`] on the adapter's worker thread unwinds to the adapter's own join.
//!
//! No value here is secret: the stored value is a fixed marker ([`script::MARKER_VALUE`]), the store is
//! the fake bus and the profile folder is on tmpfs ([`environment`]).
//!
//! The eleven decoder targets of network and other-device input (`mailbox_wire` to `opened_payload`,
//! and `yamux_frames`) each call the `run` of one family of [`decoders`]; the `key_files` target calls [`key_files`],
//! the family of the profile files read before `SQLCipher` opens. None of them shares a reply-path
//! module but the tmpfs profile folder of [`environment`].

pub mod breach;
pub mod closed_list;
pub mod decoders;
pub mod environment;
pub mod fake_bus;
pub mod frame;
pub mod header_oracle;
pub mod key_files;
pub mod known_panics;
pub mod message_target;
pub mod operation_rates;
pub mod outcome_oracle;
pub mod reply_target;
pub mod reply_types;
pub mod sasl;
pub mod script;
pub mod seeds;
pub mod sender_patch;
pub mod signals;
pub mod transcript;
