// SPDX-License-Identifier: AGPL-3.0-only
//! Account, device, network and sync logic; no direct I/O (ports and traits).
//!
//! Skeleton slice (PS-016): the pieces two devices need to exchange one
//! end-to-end encrypted message through a mailbox, with no network, disk or
//! clock of their own (the clock is injected, the bytes go in and out as
//! values):
//!
//! - [`account`]: the identity of a device, derived from the recovery seed;
//! - [`device_id`]: the id a new device of an account takes;
//! - [`contact`]: the public card a device hands out so others can write to it;
//! - [`envelope`]: what travels inside a mailbox blob next to the ciphertext;
//! - [`frame`]: what a session-starting message carries inside its padded
//!   plaintext: the session binding and the sender's signed records;
//! - [`registration`]: the records and prekeys a new device publishes (F01);
//! - [`linked_list`] and [`revoked_list`]: the `DeviceList` v+1 an account device
//!   signs to list a linked device and to revoke one (F06, F07);
//! - [`joined_list`]: the `DeviceList` v+1 that signs a join of lists as it is (reconcile, recovery);
//! - [`recovery`]: the `DeviceList` v+1 and the bundle a device signs when it
//!   recovers an existing account from the seed (F08);
//! - [`padding`]: the padded plaintext sizes behind the blob buckets of spec section 4.5;
//! - [`outbound`] and [`inbox`]: the sending and the receiving state machines.
//!
//! Module graph, without cycles: [`padding`], [`envelope`], [`frame`], [`contact`] ←
//! [`error`] ← [`account`] ← [`outbound`], [`inbox`].

#![deny(missing_docs)]

pub mod account;
pub mod contact;
pub mod device_id;
pub mod envelope;
pub mod error;
pub mod frame;
pub mod inbox;
pub mod joined_list;
pub mod linked_list;
pub mod outbound;
pub mod padding;
pub mod recovery;
pub mod registration;
pub mod revoked_list;
