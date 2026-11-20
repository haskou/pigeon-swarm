// SPDX-License-Identifier: AGPL-3.0-only
//! Encrypted local storage (spec §2.1, §3.3): native `SQLCipher` today; the
//! web encrypted `IndexedDB` adapter comes with ADR 0005 gate G4.
//!
//! - [`database`]: the `SQLCipher` database, opened with the
//!   `pigeon_crypto::local_protection::database_key::DatabaseKey` and the fixed
//!   pragma policy of PS-021 (memory security, secure delete, rollback journal,
//!   temporary data in memory, no `SQLCipher` log). All local state lives here
//!   (spec §3.3 "Everything in `SQLCipher`"). `Database::transaction` commits
//!   several record writes together or none (PS-482).
//! - [`key_files`]: the files next to the database that are needed to open it
//!   and therefore cannot be inside it: `<db>.rootkey` (the wrapped root key and
//!   the wrapped database key) and one `<db>.locator-<kind hex>` per factor kind
//!   (ADR 0008 section 2.10), with the re-wrap write order of that section.
//! - [`device_state`]: what one device keeps inside the database (spec §3.2):
//!   its `registration_id`, drawn once, and its device authentication key,
//!   sealed under the root key.
//! - [`account_binding`]: the account a profile belongs to, so a seed of another
//!   account is refused (PS-411).
//! - [`prekey_ids`]: the one-time prekey ids the device has used, so none is
//!   drawn twice (ADR 0014 section 2.6 rule 4, PS-411).
//! - [`private_prekeys`]: the private halves of the published prekeys, sealed
//!   under the root key in one record next to the device state (PS-421), replaced
//!   with a compare-and-swap (PS-450).
//! - [`batch_sequence`]: the highest prekey batch sequence sent to each node,
//!   which only goes up (PS-450).
//! - [`contacts`]: for each contact, the key it is pinned to and the signed
//!   `IdentityDoc` and `DeviceList` bytes last accepted, replaced with a
//!   compare-and-swap (PS-446).
//! - [`contact_device_notices`]: one record per contact with the device keys its
//!   revoked set newly gained, written in the transaction that stores the
//!   revocation and kept until the user acknowledges them (ADR 0011 section
//!   2.6, merge list, point 6.6).
//! - [`own_records`]: the exact signed `IdentityDoc` and `DeviceList` bytes the
//!   profile published about itself, kept so they are never signed again at
//!   the same version (PS-478).
//! - [`offered_keys`]: the device keys this device offered in a published
//!   `DeviceList` whose linking is not settled, so the next own list revokes
//!   them after a restart (ADR 0025 A9, PS-710).
//! - [`own_mailboxes`]: the mailbox key, the write key of each registration
//!   version and the current version of each mailbox this device registered,
//!   both keys sealed under the root key (PS-500).
//! - [`received_grants`]: the account-wide write grants received from other
//!   devices, per sender device and network, the write key sealed (PS-500).
//! - [`correspondents`]: the accounts this account accepted as correspondents
//!   (started a conversation with, replied to, added as a contact), the set a
//!   write grant may go to (ADR 0021 section 2.5); written by user actions only.
//! - [`own_device_notices`]: three records, the observed set of the own
//!   account, its fixed anchor (`own.observation_anchor.v1`: the own key,
//!   its listing id L and the baseline tombstone set T) and the notices of
//!   `DeviceList` changes this device did not make, written only from a
//!   `pigeon-crypto` `ObservedTransition` (ADR 0027, PS-803).
//! - [`rotation_mark`]: the schedule of the write-key rotation that card PS-808
//!   runs, per own mailbox: the keys a rotation was done for and the rounds
//!   that wait for their deadline, written in the transaction that commits an
//!   observed transition (`own.rotation_mark.v1`; ADR 0027 section 2.8, ADR
//!   0021 section 2.6, PS-804, PS-1262).
//! - [`sessions`]: the sessions table, one row per device address holding the
//!   opaque session record with its provenance byte (ADR 0011 section 2.6 R1,
//!   R2; PS-484).
//! - [`seen_base_keys`]: the base keys of the first messages this device
//!   accepted, per prekey pair, so a replayed first message is refused after
//!   its state left the session record or the record was lost (ADR 0011
//!   section 2.6, "Replay and delivery order").
//!
//! This crate names no cryptographic library: keys and wraps come from
//! `pigeon-crypto`, file durability from `pigeon-platform`.

pub mod account_binding;
pub mod batch_sequence;
pub mod contact_device_notices;
pub mod contacts;
pub mod correspondents;
pub mod database;
pub mod device_state;
pub mod error;
pub mod grant_fanout;
pub mod key_files;
mod mailbox_names;
pub mod offered_keys;
pub mod own_device_notices;
pub mod own_mailboxes;
pub mod own_records;
pub mod prekey_ids;
pub mod private_prekeys;
pub mod received_grants;
pub mod rotation_mark;
pub mod seen_base_keys;
pub mod sessions;

// The unit tests build their real password chain with the one fixture the
// integration tests use; the path is relative to `src/`. The fixture names this
// crate as `pigeon_store`, as an integration test does, so the unit build gives
// itself that name.
#[cfg(test)]
extern crate self as pigeon_store;
#[cfg(test)]
#[path = "../tests/it/shared.rs"]
mod test_fixture;
