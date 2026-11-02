// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the Win32 leaf; platform cfg is allowed here like in `platform`.

#[cfg(windows)]
pub fn windows_only() {}
