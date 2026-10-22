// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a module reached through `#[path]`.

#[cfg(feature = "extra")]
pub struct Extra;
