// SPDX-License-Identifier: AGPL-3.0-only
//! What the adapter does. The audit test appends the violations here.

/// Uses the row tagged for the adapter: the audit pass removes the row, so this stays silent.
pub fn tagged_row_use() -> usize {
    libsignal_core::curve::generate().serialize().len()
}
