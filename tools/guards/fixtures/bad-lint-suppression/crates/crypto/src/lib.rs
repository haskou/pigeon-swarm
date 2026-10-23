// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the `kdf` module may suppress, nothing else.
// Violation: the inner attribute of the crate root.
#![allow(clippy::disallowed_types)]

pub mod kdf;
pub mod outside;
