// SPDX-License-Identifier: AGPL-3.0-only
//! Facade over `libsignal`, `OpenMLS` and KDF/AEAD; the only crate with cryptographic dependencies.
//!
//! Module map (each module doc names its ADR): seed and identity ([`seed`], [`creation`],
//! [`identity`], [`identity_pq`], [`account`], [`device`], [`registration_id`]); signed records
//! ([`identity_records`], [`dual_signature`], [`device_bundle`], [`prekey_batch`],
//! [`signature_gate`]); sessions ([`session`], [`prekeys`], [`safety_number`],
//! [`device_fingerprint`], [`device_auth`]); mailboxes ([`mailbox_key`], [`mailbox_write_key`],
//! [`mailbox_registration`], [`mailbox_stand_in`], [`mailbox_proof`], [`mailbox_write_proof`],
//! [`mailbox_read_proof`], [`mailbox_confirm_proof`], [`intro_read_proof`],
//! [`intro_confirm_proof`], [`intro_queue_key`], [`write_grant`], [`received_write_key`],
//! [`secret_payload`]); history ([`history`]); local protection ([`password`], [`kdf`],
//! [`factor`], [`local_protection`]); shared ([`clock`], [`random`], [`error`]).
//!
//! Facade rule: no libsignal type appears in any public signature (ADR 0001 section 2.7 rule 1,
//! spec 3.13.5 rule 1). `public_items.txt` (`tests/it/public_inventory.rs`) pins every public item;
//! `tests/it/public_surface.rs` binds every re-exported item and the signatures it lists by
//! compile. The test-support modules `work_count`, `kdf_timing`, `log_forms` and `canary_bytes`
//! are pinned by the inventory only.
//!
//! The secret types (`Password`, `Seed`, `IdentityPrivateKey`, `DeviceAuthKey`, `MailboxKey`,
//! `MailboxWriteKey`, `ReceivedWriteKey`, `WriteGrant`, `ReceivedWriteGrant`, `SecretPayload`,
//! `RootKey` and every later one; spec 3.4 invariant 3, spec 3.13.5) zeroize on drop, are filled
//! only in place, have no `Debug`, `Display`, `Serialize`, `Deserialize`, `Clone`, `Copy`,
//! `PartialEq`, `Hash`, `Default`, bytes getter, `AsRef` or `Deref`, and leave a product build only
//! through a function that encrypts them (ADR 0001 section 2.5); `tests/secret_types_ui.rs`
//! enforces it by compile-fail tests with a printable control type, so the harness cannot pass
//! vacuously.
//!
//! The crate reads no system clock (`clippy.toml`, [`clock`]) and has no platform code;
//! `pigeon_platform::harden_process` disables core dumps at every process entry point.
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
// The time an unlock measured around its Argon2id derivation, for the test that tells a host
// too slow for the unlock time budget from a broken raise (ADR 0002 section 2.5); absent from a
// product build (`tools/dev/product-artifact-check.sh`).
#[cfg(feature = "test-support")]
pub mod kdf_timing;
// The fixed test seeds shared by the tests of every crate, parsed and derived by the product
// code; absent from a product build (`tools/dev/product-artifact-check.sh`).
#[cfg(feature = "test-support")]
pub mod mothers;
// The one check of the log-secret tests of every crate: a captured log is searched for every
// printed form of a value (hex, `Debug` decimal list, text, `Display`), whitespace ignored;
// absent from a product build (`tools/dev/product-artifact-check.sh`, `PAC_MARKERS`).
#[cfg(feature = "test-support")]
pub mod log_forms;
// Exact counts of the signature checks, canonical key checks and hashed bytes of the calling
// thread, for the constant-work tests of other crates; absent from a product build
// (`tools/dev/product-artifact-check.sh`).
#[cfg(feature = "test-support")]
pub mod work_count;
// The runtime check of the `argon2-heavy` nextest group: the Argon2id entry fails a nextest
// test outside that group; absent from a product build (`tools/dev/product-artifact-check.sh`).
#[cfg(any(test, feature = "test-support"))]
mod argon2_group;
// The private bytes of the mailbox, write and received write keys, for the canary scan of the
// F07 scene (spec 7.3); absent from a product build (`tools/dev/product-artifact-check.sh`).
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

    /// Serializes across processes the tests that allocate an Argon2 matrix of 256 MiB or more:
    /// nextest runs each test in its own process, and several such matrices at once are killed
    /// by the OOM killer without a message (ADR 0002 section 1). The lock is an exclusive lock on
    /// a file in the system temporary directory, released when the returned file is dropped.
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
