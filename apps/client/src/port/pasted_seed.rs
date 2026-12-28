// SPDX-License-Identifier: AGPL-3.0-only
//! What happens to the pasteboard after the person pasted a recovery seed and
//! the seed was accepted: the text goes to the system once more, which clears
//! the pasteboard if it still holds that text.
//!
//! This port is apart from the one that copies a public value
//! ([`super::public_copy`]): who holds one cannot reach the other.
//!
//! Two callers use this port, on a system where it is there at all: the restore
//! of an account, right after its seed is accepted and before any node is asked,
//! and the check of the paper copy, after a match. [`PastedCopy`] is the one
//! value that says so, for the call and for the words of the screen.

use crate::secret::SecretText;

/// What the app does with a pasted copy of a seed it accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastedCopy {
    /// It tries to clear the copy. No one learns whether it went.
    Tried,
    /// It does nothing: the copy stays until something else is copied.
    Left,
}

impl PastedCopy {
    /// What happens with `port`: the clear is tried exactly where a port is.
    #[must_use]
    pub fn of(port: Option<&dyn PastedSeed>) -> Self {
        port.map_or(Self::Left, |_| Self::Tried)
    }
}

/// The system pasteboard, as the place a pasted seed may still be on. It can
/// go to the thread that takes the seed, so the trait asks for [`Send`].
pub trait PastedSeed: Send {
    /// Hands over `seed`, the accepted text, to be cleared from the pasteboard
    /// if it is still there. Call it only for a text that was accepted as a
    /// seed: any other text is data of the person.
    ///
    /// The text is moved in, never copied, and wiped when the work ends. The
    /// call returns at once and answers nothing: no caller can say that the
    /// pasteboard is clean. While one text is at work a second one is wiped
    /// and does nothing.
    fn clear_if_still_held(&self, seed: SecretText);
}
