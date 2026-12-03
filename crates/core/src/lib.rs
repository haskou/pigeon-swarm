// SPDX-License-Identifier: AGPL-3.0-only
//! Account, device, network and sync logic; no direct I/O (ports and traits).
//! The pieces two devices need to exchange one end-to-end encrypted message
//! through a mailbox, with no network, disk or clock of their own: the clock is
//! injected, the bytes go in and out as values.
//!
//! Where a rule lives and what each layer holds: ADR 0028 section 2.2.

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
