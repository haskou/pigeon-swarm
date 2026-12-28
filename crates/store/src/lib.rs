// SPDX-License-Identifier: AGPL-3.0-only
//! Encrypted local storage (spec §2.1, §3.3): native `SQLCipher` today; the
//! web encrypted `IndexedDB` adapter comes with ADR 0005 gate G4.
//!
//! All local state lives in the [`database`] (spec §3.3 "Everything in
//! `SQLCipher`"), opened with the `DatabaseKey` and a fixed pragma policy (memory
//! security, secure delete, rollback journal, temporary data in memory, no
//! `SQLCipher` log); `Database::transaction` commits several record writes
//! together or none. The files needed to open it cannot be inside it; they sit
//! beside it, in [`key_files`] (ADR 0008 section 2.10). Every other module is one record
//! family; its doc states the record layout and the rule that guards its writes.
//!
//! This crate names no cryptographic library: keys and wraps come from
//! `pigeon-crypto`, file durability from `pigeon-platform`.

/// `true` when `$ty` implements `$bound`: a trait probe that compiles either
/// way, for the unit tests that prove a type lacks a bound (a value that must
/// not be printed) and for their positive controls. Defined before every
/// module, so each test module of the crate names it.
#[cfg(test)]
macro_rules! implements {
    ($ty:ty: $bound:path) => {{
        #[allow(
            dead_code,
            reason = "a probe that holds the bound never reads this constant"
        )]
        trait Otherwise {
            const IMPLEMENTED: bool = false;
        }
        impl<T: ?Sized> Otherwise for T {}
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        #[allow(
            dead_code,
            reason = "a probe that lacks the bound never reads this constant"
        )]
        impl<T: ?Sized + $bound> Probe<T> {
            const IMPLEMENTED: bool = true;
        }
        <Probe<$ty>>::IMPLEMENTED
    }};
}

pub mod account_binding;
pub mod admission_tokens;
pub mod batch_sequence;
pub mod contact_device_notices;
pub mod contact_removal;
pub mod contacts;
pub mod correspondents;
pub mod database;
pub mod device_state;
pub mod error;
pub mod grant_fanout;
pub mod heard_from;
pub mod history;
pub mod kept_nodes;
pub mod key_files;
pub mod local_names;
mod mailbox_names;
pub mod message_requests;
pub mod network_end;
pub mod offered_keys;
pub mod outbox;
pub mod own_device_notices;
pub mod own_handles;
pub mod own_mailboxes;
pub mod own_records;
pub mod prekey_ids;
pub mod private_prekeys;
pub mod public_profiles;
pub mod received_grants;
mod record_hex;
pub mod revocation_unreached;
pub mod revoked_keys;
pub mod rotation_mark;
pub mod seen_base_keys;
pub mod seen_messages;
pub mod sessions;

// The unit tests build their real password chain with the one fixture the
// integration tests use (path relative to `src/`); the fixture names this crate
// `pigeon_store`, as an integration test does, so the unit build takes that name.
#[cfg(test)]
extern crate self as pigeon_store;
#[cfg(test)]
#[path = "../tests/it/shared.rs"]
mod test_fixture;
