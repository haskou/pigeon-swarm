// SPDX-License-Identifier: AGPL-3.0-only
//! Account, device, network and sync logic; no direct I/O (ports and traits).
//! The pieces two devices need to exchange one end-to-end encrypted message
//! through a mailbox, with no network, disk or clock of their own: the clock is
//! injected, the bytes go in and out as values.
//!
//! Where a rule lives and what each layer holds: ADR 0028 section 2.2.

#![deny(missing_docs)]

/// Whether `$type` implements `$bound`, decided at compile time by method
/// resolution: the inherent constant exists only for a type that implements
/// the trait. Defined before every module, so each test module names it.
#[cfg(test)]
macro_rules! implements {
    ($type:ty: $bound:path) => {{
        struct Probe<T>(std::marker::PhantomData<T>);
        #[allow(
            dead_code,
            reason = "used only where the type does not implement the trait"
        )]
        trait Otherwise {
            const YES: bool = false;
        }
        impl<T> Otherwise for Probe<T> {}
        #[allow(
            dead_code,
            reason = "read only where the type implements the trait; the other expansions use the fallback"
        )]
        impl<T: $bound> Probe<T> {
            const YES: bool = true;
        }
        <Probe<$type>>::YES
    }};
}

pub mod account;
pub mod base_key_list;
pub mod contacts;
pub mod device_id;
pub mod envelope;
pub mod error;
pub mod frame;
pub mod full_handle;
pub mod grants;
pub mod handle_publication;
pub mod held_record;
pub mod history;
pub mod inbox;
pub mod linking;
pub mod message_requests;
pub mod outbound;
pub mod outbox;
pub mod own_doc;
pub mod own_list;
pub mod padding;
pub mod payload;
pub mod profile_record;
pub mod record;
pub mod recovery;
pub mod registration;
pub mod rotation;
pub mod schedule;
pub mod seen_messages;
pub mod send;
#[cfg(test)]
mod test_seed;
pub mod time;
