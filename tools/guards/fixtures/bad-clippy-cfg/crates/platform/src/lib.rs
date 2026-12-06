// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the platform crate is exempt from the platform-cfg rule and not from this one.

pub mod forms;

// Violation: a banned call that only the product builds, and its twin that only clippy reads.
#[cfg(not(clippy))]
pub fn banned_in_the_product() {}

#[cfg(clippy)]
pub fn banned_in_the_product() {}
