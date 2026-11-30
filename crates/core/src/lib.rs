// SPDX-License-Identifier: AGPL-3.0-only
//! Account, device, network and sync logic; no direct I/O (ports and traits).
//! The pieces two devices need to exchange one end-to-end encrypted message
//! through a mailbox, with no network, disk or clock of their own: the clock is
//! injected, the bytes go in and out as values.
//!
//! - Identity: [`account`] (from the recovery seed), [`device_id`],
//!   [`registration`] (the records and prekeys a new device publishes, F01, and
//!   the rules of their upkeep), [`recovery`] (F08), [`rotation`] (the delay of
//!   the write-key rotation and the silent bound of a retired pair).
//! - Contacts: [`contacts`] (the Verified and changed rules of a contact and the verdict the store
//!   applies, F09).
//! - Records: [`record`] (fixed-layout stored record codec), [`held_record`]
//!   (version floor and verdict on a served list), [`own_list`] (the one signer
//!   of the own `DeviceList`, F06 to F08).
//! - Wire: [`envelope`], [`frame`] (the session-starting plaintext),
//!   [`padding`] (spec section 4.5 buckets), [`payload`] (text and write grants
//!   in a `SecretPayload`), [`error`].
//! - State machines: [`outbound`] and [`inbox`]; [`send`] holds what one open
//!   fetched, [`inbox::intro_answers`] bounds the intro answers of one
//!   open, and [`inbox::route`] decides the branch a blob takes.
//!
//! Module graph, without cycles: [`padding`], [`envelope`], [`frame`] ←
//! [`error`] ← [`payload`], [`account`] ← [`outbound`], [`inbox`].

#![deny(missing_docs)]

pub mod account;
pub mod contacts;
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
pub mod rotation;
pub mod send;
#[cfg(test)]
mod test_seed;
