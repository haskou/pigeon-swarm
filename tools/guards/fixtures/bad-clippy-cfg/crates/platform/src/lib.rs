// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the platform crate is exempt from the platform-cfg rule and not from this one.

pub mod forms;
pub mod macros;

// Violation: the escape of SL-PS833 follow-up 1, a banned call that only the product builds.
#[cfg(not(clippy))]
pub fn banned_in_the_product() {}

#[cfg(clippy)]
pub fn banned_in_the_product() {}

pub mod gates;
