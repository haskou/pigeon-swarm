// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice (ADR 0027): how this device notices a change of its
//! own account's `DeviceList` that it did not make.
//!
//! The `DeviceList` names no signer, every device holds the seed, and
//! reconcile re-signs changes it did not make, so "this device signed it"
//! means nothing. Instead each profile keeps the **observed set**
//! ([`observed_set::ObservedSet`]): every device key any verified own list has
//! shown it, with its state. Every own list that reaches the device, on any
//! path, goes through one **observation step**
//! ([`transition::ObservedTransition::observe_received`]): a cheap evidence
//! test before any signature, both signatures only when the list would change
//! the set or raise a notice, then each change is classified into a notice
//! ([`notice::OwnDeviceNoticeKind`]) unless it is the **intended change** of a
//! gated operation on this device, which only the signature of the list it
//! belongs to mints ([`intended::IntendedDeviceList`]). Whether a
//! list displaces this device is judged on that list alone against the fixed
//! anchor of the profile ([`anchor::OwnDeviceAnchor`]: the own key, its
//! listing id and the baseline tombstone set), which the baseline
//! constructors fix with the first observed set.
//!
//! The observed set is used for notices only: it never feeds a signature, an
//! authorisation, a session or a list this device publishes. This module has
//! no I/O; `pigeon-store` persists the set and the notices, and every one of
//! its writers takes the [`transition::ObservedTransition`] that only this
//! module makes.

pub mod anchor;
pub mod error;
mod evidence;
pub mod intended;
pub mod notice;
pub mod observed_set;
mod step;
pub mod transition;

#[cfg(test)]
mod anchor_tests;
#[cfg(test)]
mod cap_tests;
#[cfg(test)]
mod codec_tests;
#[cfg(test)]
mod displacement_tests;
#[cfg(test)]
mod intended_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod revoked_tests;
#[cfg(test)]
mod tests;
