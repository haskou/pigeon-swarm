// SPDX-License-Identifier: AGPL-3.0-only
//! Where a command writes: its notes to standard error and its output to
//! standard output.

/// The two writers of a command: `notes` (standard error) for the lines that
/// tell the user what happens, `output` (standard output) for what a script
/// reads. Two fields of one shape, so a call site names which is which.
pub(super) struct Sinks<'a, N, O> {
    pub(super) notes: &'a mut N,
    pub(super) output: &'a mut O,
}
