// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a sibling of the file that has a row. The old `src/kdf` directory row is gone,
//! so a file below the directory is no exception.

// Violation: no file of `kdf` has a row.
#[allow(clippy::disallowed_types)]
pub struct Sibling;
