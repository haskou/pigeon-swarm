// SPDX-License-Identifier: AGPL-3.0-only
//! Account, device, network and sync logic; no direct I/O (ports and traits).
//!
//! The pieces two devices need to exchange one end-to-end encrypted message
//! through a mailbox, with no network, disk or clock of their own (the clock is
//! injected, the bytes go in and out as values):
//!
//! - [`account`]: the identity of a device, derived from the recovery seed;
//! - [`device_id`]: the id a new device of an account takes;
//! - [`envelope`]: what travels inside a mailbox blob next to the ciphertext;
//! - [`error`]: the error of the domain layer;
//! - [`frame`]: what a session-starting message carries inside its padded
//!   plaintext: the session binding and the sender's signed records;
//! - [`record`]: the reader and the writer of a fixed-layout stored record (format byte,
//!   big-endian numbers, exact length, canonical gate);
//! - [`registration`]: the records and prekeys a new device publishes (F01);
//! - [`held_record`]: the version floor of a served `IdentityDoc` or `DeviceList`
//!   against the one held, and the verdict of a waiting device on a served list;
//! - [`own_list`]: the one signer of the account's own `DeviceList` v+1 (link a
//!   device, recover, revoke, reconcile; F06, F07, F08), over a join that only
//!   verified lists can build;
//! - [`recovery`]: the bundle a device signs when it recovers an existing
//!   account from the seed (F08);
//! - [`padding`]: the padded plaintext sizes behind the blob buckets of spec section 4.5;
//! - [`payload`]: the payload envelope of a device-bound message (text, a write
//!   grant, or both), written into a `SecretPayload` and read back;
//! - [`outbound`] and [`inbox`]: the sending and the receiving state machines;
//! - [`send`]: what one open of the profile fetched, and the sender it confirms;
//!   [`inbox::intro_answers`] bounds the intro answers of one open.
//!
//! Module graph, without cycles: [`padding`], [`envelope`], [`frame`] ←
//! [`error`] ← [`payload`], [`account`] ← [`outbound`], [`inbox`].

#![deny(missing_docs)]

pub mod account;
pub mod device_id;
pub mod envelope;
pub mod error;
pub mod frame;
pub mod grants;
pub mod held_record;
pub mod inbox;
pub mod outbound;
pub mod own_list;
pub mod padding;
pub mod payload;
pub mod record;
pub mod recovery;
pub mod registration;
pub mod send;
#[cfg(test)]
mod test_seed;
