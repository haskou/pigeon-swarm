// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a custom cfg set by the build script (the emission is
//! what fails; the custom name itself is not a platform key).

#[cfg(linux_like)]
pub fn linux_only() {}
