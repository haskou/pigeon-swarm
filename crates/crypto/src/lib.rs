// SPDX-License-Identifier: AGPL-3.0-only
//! Facade over `libsignal`, `OpenMLS` and KDF/AEAD; the only crate with cryptographic dependencies.
//!
//! # What is here (PS-014, the walking skeleton)
//!
//! - [`seed::Seed`] to [`identity::IdentityPrivateKey`] (ADR 0001 section 2.3),
//!   [`identity::IdentityPublicKey`] in canonical form and [`account::AccountId`]
//!   (section 2.9);
//! - [`prekeys::generate_prekeys_with_registration_id`] makes the public bundle and the private
//!   prekeys of a device, with an injected [`clock::Clock`];
//! - [`session::Session`] runs PQXDH and the Double Ratchet between two devices;
//! - [`device_auth::DeviceAuthKey`] signs mailbox challenges with `XEdDSA`;
//! - [`seed::Seed::parse_typed`] reads a typed recovery seed (ADR 0001 section 2.2);
//!   [`creation::begin`] makes a new seed as a [`creation::PendingSeed`], shown
//!   once and confirmed by retyping one display group (section 2.5, PS-114);
//! - [`identity_records`] signs and verifies the dual-signed identity records
//!   `IdentityDoc`, `DeviceList` and `Profile` and merges device lists (spec
//!   §3.1, ADR 0012 section 2.8, PS-020);
//! - [`device_bundle`] and [`prekey_batch`] build and verify the device
//!   bundle and the batches of one-time prekeys that a device signs with its
//!   authentication key, and [`identity_records::device_join`] is a node's
//!   persistent join of the `DeviceList`s it accepted (ADR 0014, PS-310).
//! - [`mailbox_key`], [`mailbox_write_key`] and [`mailbox_registration`] hold the
//!   per-mailbox keys, the mailbox id (`SHA-256` of a prefix and the canonical
//!   public key) and the signed registration record with its version floor (ADR
//!   0021 sections 2.1 to 2.3, PS-493); both keys are hedged when a profile is
//!   unlocked (ADR 0013 rows 26 and 27).
//! - [`mailbox_write_proof`], [`mailbox_read_proof`] and [`intro_read_proof`] are
//!   the three proofs of the mailbox protocol: the write key's proof of a `Put`,
//!   the mailbox key's proof of a `Get` and the device key's proof of a
//!   `ReadIntro` (ADR 0021 sections 2.4, 2.5 and 2.7, PS-494).
//!   [`mailbox_confirm_proof`] and [`intro_confirm_proof`] are the confirms of
//!   processed blobs, by the mailbox key and by the device key (sections 2.7,
//!   2.8 and 2.11). [`write_grant`]
//!   carries the private write key to a grantee, and only inside a
//!   [`secret_payload::SecretPayload`] that a session encrypts; what the grantee
//!   reads is a [`received_write_key::ReceivedWriteKey`], never a
//!   [`mailbox_write_key::MailboxWriteKey`] (PS-864).
//! - [`intro_queue_key`] is the one place that hashes the key of a device's intro
//!   queue (ADR 0021 section 2.7, PS-555); the node never hashes (ADR 0004).
//! - [`device_fingerprint`] is the one place that computes the short
//!   fingerprint of a device key, shown on the Devices rows and in the
//!   own-device notices (ADR 0001 section 2.10, PS-811).
//! - [`safety_number`] is the 60-digit number that two users compare to confirm
//!   each other's identity keys: libsignal's `Fingerprint` over two validated
//!   [`identity::IdentityPublicKey`] values, built only by
//!   [`safety_number::SafetyNumber::between`] (ADR 0001 section 2.11, PS-970).
//! - [`signature_gate`] is the shared limit on the signature checks of received
//!   records: a node's gated entries ask it right before their first signature
//!   (spec 4.5, PS-397, PS-961).
//! - `work_count` (feature `test-support` only) counts the signature checks,
//!   canonical key checks and hashed bytes of the calling thread, so the
//!   constant-work tests of the node compare exact counts (PS-652).
//! - `kdf_timing` (feature `test-support` only) holds the time that the last
//!   unlock of the calling thread handed to the raise policy of ADR 0002
//!   section 2.5, so a test can tell a host too slow for the unlock time budget
//!   from a raise that is broken (SL-HOLD-PS1073).
//! - `log_forms` (feature `test-support` only) is the one check of the log-secret
//!   tests: a captured log is searched for every printed form of a value (hex,
//!   `Debug` decimal list, text, `Display`), whitespace ignored (PS-1421).
//! - `mothers` (feature `test-support` only) holds the fixed test seeds that
//!   the tests of every crate share, parsed and derived by the product code
//!   (PS-1227).
//! - `canary_bytes` (feature `test-support` only) copies the private bytes of
//!   a mailbox key, a write key or a received write key into a zeroizing
//!   array, for the canary scan of the end-to-end tests (spec 7.3, ruling
//!   SL-RULE-809 part B).
//!
//! No libsignal type appears in any public signature (ADR 0001 section 2.7
//! rule 1, spec §3.13.5 rule 1). `public_items.txt` (the inventory test
//! `tests/it/public_inventory.rs`) pins the signature of every public item and
//! fails on any new, removed or changed one. `tests/it/public_surface.rs` binds
//! by compile every re-exported item (each `use` line of `public_items.txt`,
//! required in the same change) and the signatures it lists, as a second pin.
//! The test-support modules `work_count`, `kdf_timing`, `log_forms` and
//! `canary_bytes` are pinned by the inventory only (for `canary_bytes`, ruling
//! SL-RULE-809 part B).
//!
//! # Secret-type policy (spec §3.4.3, PS-017)
//!
//! `Password`, `Seed`, `IdentityPrivateKey`, `DeviceAuthKey`, `MailboxKey`,
//! `MailboxWriteKey`, `ReceivedWriteKey`, `WriteGrant`, `ReceivedWriteGrant`,
//! `SecretPayload` and `RootKey` are the secret types of this crate. Every secret type, now
//! and in later cards (`HistoryKey`, `PendingSeed`, ...), follows the same rules:
//!
//! - the bytes live in zeroize-on-drop storage and are wiped when the value is dropped;
//! - no `Debug`, `Display`, `Serialize`, `Deserialize`, `Clone`, `Copy`, `PartialEq`,
//!   `Hash` or `Default` (no derive, no manual impl);
//! - no bytes getter, `AsRef<[u8]>` or `Deref`: a secret only leaves through an
//!   explicit function that encrypts it (ADR 0001 section 2.5), in a product
//!   build; tests read the private bytes of the mailbox keys through
//!   `canary_bytes`;
//! - the rules are enforced by compile-fail tests (`tests/secret_types_ui.rs`,
//!   `trybuild`), with a printable control type that must compile so the
//!   harness cannot pass vacuously.
//!
//! `Password` is a fixed 1024-byte zeroizing block plus a zeroizing length with
//! a bounded writer that refuses to exceed the capacity (ADR 0002 section 2.2,
//! amended 2026-10-22); the others are fixed-size zeroizing blocks. A secret
//! block can only be filled in place (`Secret::zeroed` then `fill_in_place`):
//! the by-value constructor is private so no caller leaves a stack copy.
//! `Password` is built only through `Password::for_set` and
//! `Password::for_unlock` (NFKC, ADR 0002 section 2.2); `RootKey` (PS-021) is
//! the key that the password and the keystore factor protect.
//!
//! # Local protection (PS-021)
//!
//! [`kdf`] is the password KDF of ADR 0002 (the only module that names the
//! `argon2` types) and [`local_protection`] wraps the [`local_protection::RootKey`]
//! with AES-256-GCM under it (spec §3.3, ADR 0008 section 2.9).
//!
//! # No system clock, no platform code
//!
//! This crate never reads the system clock (`clippy.toml` forbids it, see the
//! [`clock`] module) and has no platform code. Core dumps are disabled by
//! `pigeon_platform::harden_process` (core limit zero and `PR_SET_DUMPABLE=0`
//! on Linux), which the process entry points call first.
#![deny(clippy::pub_use, unreachable_pub, missing_docs)]

pub mod account;
pub mod clock;
pub mod creation;
pub mod device;
pub mod device_auth;
pub mod device_bundle;
pub mod device_fingerprint;
pub mod dual_signature;
pub mod error;
pub mod factor;
mod factor_construction;
pub mod history;
pub mod identity;
pub mod identity_pq;
pub mod identity_records;
pub mod intro_confirm_proof;
pub mod intro_queue_key;
pub mod intro_read_proof;
pub mod kdf;
pub mod local_protection;
pub mod mailbox_confirm_proof;
pub mod mailbox_key;
pub mod mailbox_proof;
pub mod mailbox_read_proof;
pub mod mailbox_registration;
pub mod mailbox_stand_in;
pub mod mailbox_write_key;
pub mod mailbox_write_proof;
pub mod password;
pub mod prekey_batch;
pub mod prekeys;
pub mod random;
pub mod received_write_key;
pub mod registration_id;
pub mod safety_number;
pub mod secret_payload;
pub mod seed;
pub mod session;
pub mod signature_gate;
pub mod write_grant;
// The time an unlock measured around its Argon2id derivation, for the test that
// tells a host too slow for the unlock time budget from a broken raise
// (SL-HOLD-PS1073); absent from a product build
// (`tools/dev/product-artifact-check.sh`).
#[cfg(feature = "test-support")]
pub mod kdf_timing;
// The fixed test seeds shared by the tests of every crate (PS-1227,
// SL-HOLD-PS1227); absent from a product build
// (`tools/dev/product-artifact-check.sh`).
#[cfg(feature = "test-support")]
pub mod mothers;
// The one check of the log-secret tests of every crate: a captured log is searched
// for every printed form of a value (PS-1421); absent from a product build
// (`tools/dev/product-artifact-check.sh` lists `log_forms` in `PAC_MARKERS`).
#[cfg(feature = "test-support")]
pub mod log_forms;
// Exact operation counts for the constant-work tests of other crates (PS-652);
// absent from a product build (`tools/dev/product-artifact-check.sh`).
#[cfg(feature = "test-support")]
pub mod work_count;
// The runtime holder of the `argon2-heavy` nextest group (PS-832): the Argon2id
// entry fails a nextest test outside that group; absent from a product build
// (`tools/dev/product-artifact-check.sh`).
#[cfg(any(test, feature = "test-support"))]
mod argon2_group;
// The private bytes of the mailbox, write and received write keys, for the
// canary scan of the F07 scene (spec 7.3, security-lead ruling SL-RULE-809
// part B); absent from a product build (`tools/dev/product-artifact-check.sh`).
#[cfg(any(test, feature = "test-support"))]
pub mod canary_bytes;

mod address;
mod bundle_wire;
mod derive;
mod framing;
#[cfg(test)]
mod kem_acvp_vectors;
#[cfg(test)]
mod key_probes;
mod keys;
mod mailbox_scalar;
mod ready;
mod secret;
#[cfg(test)]
mod test_directory;
#[cfg(test)]
mod test_support {
    //! Helpers shared by the unit tests (compiled only under `cfg(test)`).

    use std::fs::{File, OpenOptions};

    /// Serializes the tests that allocate an Argon2 matrix of 256 MiB or more
    /// across processes: `cargo nextest` runs every test in its own process, and
    /// several such matrices at once are killed by the OOM killer in the 3.9 GiB
    /// development VM without a message (handbook "Toolchain"; ADR 0002 section 1).
    /// The lock is an exclusive lock on a file in the system temporary directory,
    /// released when the returned file is dropped.
    pub(crate) fn exclusive_memory_lock() -> File {
        let path = std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .expect("the lock file can be opened");
        file.lock().expect("the lock can be taken");
        file
    }
}
