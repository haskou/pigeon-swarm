// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the macOS leaf; platform cfg is allowed here like in `platform`.

#[cfg(target_os = "macos")]
pub fn macos_only() {}
