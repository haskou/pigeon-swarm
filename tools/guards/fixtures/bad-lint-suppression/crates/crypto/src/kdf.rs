// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the file `src/kdf.rs` lost its row (PS-833); the module is a directory now.

pub mod derivation;
pub mod other;

// Violation: the old file row is gone.
#[allow(clippy::disallowed_types)]
pub struct Old;
