// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the file `kdf/derivation.rs` has a row in the table of reviewed suppression sites
//! (PS-833), so it may suppress the disallowed types (ADR 0002 section 2.4); the methods stay forbidden.

#[allow(clippy::disallowed_types)]
pub struct Hasher;
