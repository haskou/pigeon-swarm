// SPDX-License-Identifier: AGPL-3.0-only
//! Facade over `libsignal`, `OpenMLS` and KDF/AEAD; the only crate with cryptographic dependencies.
//!
//! # What is here (PS-014, the walking skeleton)
//!
//! - [`seed::Seed`] to [`identity::IdentityPrivateKey`] (ADR 0001 section 2.3),
//!   [`identity::IdentityPublicKey`] in canonical form and [`account::AccountId`]
//!   (section 2.9);
//! - [`prekeys::generate_prekeys`] makes the public bundle and the private
//!   prekeys of a device, with an injected [`clock::Clock`];
//! - [`session::Session`] runs PQXDH and the Double Ratchet between two devices;
//! - [`device_auth::DeviceAuthKey`] signs mailbox challenges with `XEdDSA`;
//! - [`seed::Seed::parse_typed`] reads a typed recovery seed (ADR 0001 section 2.2);
//!   [`creation::begin`] makes a new seed as a [`creation::PendingSeed`], shown
//!   once and confirmed by retyping one display group (section 2.5, PS-114).
//!
//! No libsignal type appears in any public signature (ADR 0001 section 2.7
//! rule 1). The test `tests/public_inventory.rs` fails on any new public item
//! that is not in `public_items.txt`, and `tests/public_surface.rs` pins the
//! signature of each one.
//!
//! # Secret-type policy (spec §3.4.3, PS-017)
//!
//! `Password`, `Seed`, `IdentityPrivateKey` and `DeviceAuthKey` are the secret
//! types of this crate. Every secret type, now and in later cards
//! (`HistoryKey`, `PendingSeed`, ...), follows the same rules:
//!
//! - the bytes live in zeroize-on-drop storage and are wiped when the value is dropped;
//! - no `Debug`, `Display`, `Serialize`, `Deserialize`, `Clone`, `Copy`, `PartialEq`,
//!   `Hash` or `Default` (no derive, no manual impl);
//! - no bytes getter, `AsRef<[u8]>` or `Deref`: a secret only leaves through an
//!   explicit function that encrypts it (ADR 0001 section 2.5);
//! - the rules are enforced by compile-fail tests (`tests/secret_types_ui.rs`,
//!   `trybuild`), with a printable control type that must compile so the
//!   harness cannot pass vacuously.
//!
//! `Password` is a fixed 1024-byte zeroizing block plus a zeroizing length with
//! a bounded writer that refuses to exceed the capacity (ADR 0002 section 2.2,
//! amended 2026-10-22); the others are fixed-size zeroizing blocks. A secret
//! block can only be filled in place (`Secret::zeroed` then `fill_in_place`):
//! the by-value constructor is private so no caller leaves a stack copy.
//! `Password`, its writer and the password KDF arrive with the KDF card; its
//! constructors stay crate-private until then.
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
pub mod error;
pub mod identity;
pub mod password;
pub mod prekeys;
pub mod seed;
pub mod session;

mod address;
mod bundle_wire;
mod curve_key;
mod derive;
mod framing;
mod identity_store;
mod ready;
mod secret;
