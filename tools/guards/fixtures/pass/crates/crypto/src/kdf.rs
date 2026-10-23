// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the `kdf` module is the one place that may suppress the
//! disallowed types (ADR 0002 section 2.4); the methods stay forbidden.

#[allow(clippy::disallowed_types)]
pub struct Hasher;
