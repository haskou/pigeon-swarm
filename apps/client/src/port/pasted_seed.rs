// SPDX-License-Identifier: AGPL-3.0-only
//! What happens to the pasteboard after the person pasted a recovery seed and
//! the seed was accepted: the text goes to the system once more, which clears
//! the pasteboard if it still holds that text.
//!
//! This port is apart from the one that copies a public value
//! ([`super::public_copy`]): who holds one cannot reach the other.
//!
//! Not built yet: the restore of an account from its recovery seed will call
//! this port, right after the seed is accepted. Nothing in the app calls it
//! now, so no pasted seed is cleared.

use crate::secret::SecretText;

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
