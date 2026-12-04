// SPDX-License-Identifier: AGPL-3.0-only
//! The identifiers, keys, accounts and verified records that a client names, as
//! types of this crate.
//!
//! Each wraps the value of the lower crate it stands for and delegates
//! construction, parsing, byte encoding and display to it, so a value has one
//! canonical form and a change below the SDK does not change this API. No type
//! here converts to or from the lower one through a public trait (`From`,
//! `AsRef`, `Deref`): the `pub(crate)` `from_*`, `to_*` and `as_*` functions
//! are the only way across, so a client cannot name a lower type through an SDK
//! signature.

mod account;
mod device;
mod device_key;
mod linking_id;
mod network;
mod record_kind;
mod records;
mod safety_number;

pub use account::{AccountId, AccountKeys, IdentityPqPublicKey, IdentityPublicKey};
pub use device::{DeviceId, RegistrationId};
pub use device_key::{DeviceAuthPublicKey, DeviceFingerprint};
pub use linking_id::LinkingTemporaryId;
pub use network::NetworkId;
pub use record_kind::RecordKind;
pub use records::{DeviceSet, RemoteDevice, VerifiedDeviceList, VerifiedIdentityDoc};
pub use safety_number::SafetyNumber;
