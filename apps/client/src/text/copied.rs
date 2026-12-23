// SPDX-License-Identifier: AGPL-3.0-only
//! What is said under a code box after a press on its Copy button.

/// The answer of a Copy button. A screen reader reads it aloud, so it is a
/// closed list and holds no text: the box that draws it has the words. A new
/// answer is a new entry here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyAnswer {
    /// No press, or its answer did not come yet.
    Nothing,
    /// The code is on the pasteboard.
    Copied,
    /// The code is not on the pasteboard.
    NotCopied,
}
