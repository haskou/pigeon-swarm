// SPDX-License-Identifier: AGPL-3.0-only
//! What `send` and `add-contact` say when they accepted a message request and deleted a text of it
//! (ADR 0021 section 2.7.1, "The texts of a request"): the person who wrote it never learns that,
//! so the user has to.

use std::io::Write;

/// The line before the number of the deleted messages, on standard error. It names no account, no
/// device and no text.
pub(super) const DELETED_TEXTS: &str = "note: messages in the message request of this contact were \
     deleted, because they came from a device the contact has since removed:";

/// Writes [`DELETED_TEXTS`] and `count` to `notes`, and nothing for a count of zero. Best effort:
/// the account is accepted already, and a failed line must not read as a failed command.
pub(super) fn note_deleted_texts(notes: &mut impl Write, count: usize) {
    if count > 0 {
        let _ = writeln!(notes, "{DELETED_TEXTS} {count}");
    }
}

#[cfg(test)]
mod tests {
    use super::{DELETED_TEXTS, note_deleted_texts};

    #[test]
    fn a_count_above_zero_is_one_line_and_zero_is_none() {
        for (count, line) in [(0, String::new()), (2, format!("{DELETED_TEXTS} 2\n"))] {
            let mut notes = Vec::new();
            note_deleted_texts(&mut notes, count);
            assert_eq!(String::from_utf8(notes).unwrap(), line);
        }
    }
}
