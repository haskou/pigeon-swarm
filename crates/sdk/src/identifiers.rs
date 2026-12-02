// SPDX-License-Identifier: AGPL-3.0-only
//! The identifiers of a device and a network that a client names, as types of this crate.
//!
//! Each wraps the value of the lower crate it stands for and delegates construction, parsing,
//! byte encoding and display to it, so a value has one canonical form and a change below the
//! SDK does not change this API. No type here converts to or from the lower one through a
//! public trait (`From`, `AsRef`, `Deref`): the `pub(crate)` `from_*` and `to_*` functions are
//! the only way across, so a client cannot name a lower type through an SDK signature.

mod device;
mod device_key;
mod network;
mod safety_number;

pub use device::{DeviceId, RegistrationId};
pub(crate) use device_key::DEVICE_KEY_BYTES;
pub use device_key::{DeviceAuthPublicKey, DeviceFingerprint};
pub use network::NetworkId;
pub use safety_number::SafetyNumber;
