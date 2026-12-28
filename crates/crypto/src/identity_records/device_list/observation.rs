// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice (ADR 0027): how this device notices a change of its
//! own account's `DeviceList` that it did not make. The list names no signer
//! and every device holds the seed, so "this device signed it" means nothing.
//!
//! Each profile keeps the observed set ([`observed_set::ObservedSet`]). Every
//! own list, on any path, goes through one observation step
//! ([`transition::ObservedTransition::observe_received`]): a cheap evidence
//! test before any signature, both signatures only when the list would change
//! the set or raise a notice, then each change classified into a notice
//! ([`notice::OwnDeviceNoticeKind`]) unless it is the intended change that only
//! the list's own signature mints ([`intended::IntendedDeviceList`]).
//! Displacement is judged per list against the fixed anchor
//! ([`anchor::OwnDeviceAnchor`]). The set is for notices only; a read that only
//! denies checks no key of it ([`raw::RawObservation`]). No I/O: every
//! writer of `pigeon-store` takes the [`transition::ObservedTransition`] only
//! this module makes. Notes: ADR 0027 section 10.2, `observation.rs`.

pub mod anchor;
pub mod error;
mod evidence;
pub mod intended;
pub mod notice;
pub mod observed_set;
pub mod raw;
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
