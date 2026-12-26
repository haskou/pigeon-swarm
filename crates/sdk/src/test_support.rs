// SPDX-License-Identifier: AGPL-3.0-only
//! The test support of the SDK: the in-memory network of the unit tests, the fixed seeds and the
//! signers of their records, and the one scene that a front end can run against.
//!
//! The module exists only under `cfg(test)` or the `test-support` feature, which a product build
//! never enables: a crate reaches it from its `[dev-dependencies]` alone (ADR 0004 section 9).
//! What it shows to another crate is [`OwnDeviceScene`], [`JoinedHandle`] and
//! [`mark_contact_keys_changed`], in types of this crate; the fixed seeds, the keys, the signers and
//! the permits stay inside.

pub(crate) mod account;
mod changed_keys;
#[cfg(test)]
pub(crate) mod correspondent;
mod joined_handle;
pub(crate) mod mesh;
mod own_device_scene;
#[cfg(test)]
pub(crate) mod read_limit;
pub(crate) mod seed;
pub(crate) mod signing;

pub use changed_keys::mark_contact_keys_changed;
pub use joined_handle::JoinedHandle;
pub use own_device_scene::OwnDeviceScene;
