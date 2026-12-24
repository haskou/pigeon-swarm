// SPDX-License-Identifier: AGPL-3.0-only
//! What the deletion of the account data on this device answers.
//!
//! The first question of every answer is whether the account is still open. A
//! [`DeletionRefusal`] leaves it open with nothing deleted, so the person can
//! try again at once. After a [`DeletionEnd`] it is closed. An error that this
//! client does not know, and a call with no answer, is never one of the ends
//! that say that nothing was deleted.
//!
//! The deletion of what a stopped one left has answers of its own, with no
//! "nothing was deleted" among them: a part was gone before it began.

use super::first_run::UnlockFault;

/// Why the account data is not gone, or not all of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletionFault {
    /// Nothing was deleted and the account is open.
    Refused(DeletionRefusal),
    /// The account is closed.
    Ended(DeletionEnd),
}

/// Why a deletion did not start on the open account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletionRefusal {
    /// The password was not confirmed, for this cause.
    Password(UnlockFault),
    /// The account is still being sent to another device. No password was
    /// checked.
    Sending,
}

/// How a deletion ended that closed the account and did not delete all of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletionEnd {
    /// Nothing was deleted: the key store cannot answer now.
    KeyStoreAway,
    /// Nothing was deleted, for a cause with no words of its own.
    NotStarted,
    /// The files with the messages and the contacts are gone, and this is left.
    Left(LeftBehind),
    /// Some of the data may be gone and some may be there.
    NotFinished,
}

/// What a deletion left of a profile whose files are gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftBehind {
    /// An entry may still be in the key store.
    KeyStoreEntry,
    /// The file that says which key store was used.
    KeyStoreNote,
    /// The same file, damaged. Another try does not remove it.
    DamagedNote,
}

/// Why the key file that was alone in the folder is not deleted, or not all of
/// what belongs to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemainsFault {
    /// The folder does not hold a key file alone, and the account library
    /// removed nothing: what the folder holds now says what can be done.
    NotAlone,
    /// The deletion was tried, and this is how it ended.
    Ended(RemainsEnd),
}

/// How the deletion of what was left ended, when it did not delete all of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemainsEnd {
    /// Another window has the profile open.
    OpenElsewhere,
    /// The key file is gone, and this is left.
    Left(LeftBehind),
    /// Any other failure. What is there and what is gone is not known.
    NotFinished,
}
