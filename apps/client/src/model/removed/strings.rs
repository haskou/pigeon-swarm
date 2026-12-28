// SPDX-License-Identifier: AGPL-3.0-only
//! Which words the deletion of the account data shows, by the variant of its
//! answer. No text is built from the message of an error.
//!
//! The words "nothing was deleted" are here for a [`DeletionRefusal`], and for
//! the two ends that say so ([`end`]). No other state has them.

use crate::model::first_run::strings::{Notice, Tone, unlock};
use crate::port::deletion::{DeletionEnd, DeletionRefusal, LeftBehind, RemainsEnd};
use crate::port::first_run::UnlockFault;
use crate::text::arguments::Memory;
use crate::text::first_run::{restore, unlock as keys};
use crate::text::removed::{delete, stopped};
use crate::text::{Key, NoArgs};

/// What the question says of a try that deleted nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// One notice, whose title says that nothing was deleted.
    Whole(Notice),
    /// That title, and the notice of the cause.
    Cause(Notice),
    /// That title, and the notice of a short memory with the two amounts.
    Memory(Memory),
    /// That title, the notice of the lost key, and how to delete the data by
    /// hand.
    ByHand(Notice),
}

/// The notice `notice` of the unlock, with the tone it has here: the account is
/// open and nothing is lost by it.
const fn milder(notice: Notice) -> Notice {
    Notice::warn(notice.title, notice.text)
}

/// The words of `refusal`.
#[must_use]
pub const fn refused(refusal: DeletionRefusal) -> Said {
    let fault = match refusal {
        DeletionRefusal::Sending => {
            return Said::Whole(Notice::warn(delete::REFUSED_TITLE, delete::LINKING_TEXT));
        }
        DeletionRefusal::Password(fault) => fault,
    };
    match fault {
        UnlockFault::MemoryShort { needed, available } => {
            Said::Memory(unlock::memory(needed, available))
        }
        UnlockFault::AllocFailed => Said::Cause(milder(unlock::ALLOC_FAILED)),
        UnlockFault::KeyStoreTemporary => Said::Cause(unlock::TEMPORARY),
        UnlockFault::AnotherKeyStore => Said::Cause(milder(unlock::ANOTHER_STORE)),
        UnlockFault::KeyStoreAdapterFault => Said::Cause(milder(unlock::ADAPTER_FAULT)),
        UnlockFault::KeyOfAnotherBuild => Said::Cause(milder(unlock::ANOTHER_BUILD)),
        // The notice of the unlock has no title: its screen says it.
        UnlockFault::KeyLost => {
            Said::ByHand(Notice::warn(keys::LOST_TITLE, keys::LOST_NOTICE_TEXT))
        }
        // The unlock says the others of a folder that it could not open. The
        // account is open here: the password was not confirmed, and no more is
        // known.
        UnlockFault::WrongPasswordOrFactor
        | UnlockFault::OpenElsewhere
        | UnlockFault::TargetRefused
        | UnlockFault::IncompleteCreation
        | UnlockFault::Damaged
        | UnlockFault::Stopped(_)
        | UnlockFault::Busy
        | UnlockFault::Unclassified => Said::Whole(Notice::danger(
            delete::REFUSED_TITLE,
            delete::WRONG_PASSWORD,
        )),
    }
}

/// Whether the field shows a fault after `refusal`: only when the typed text can
/// be the cause.
#[must_use]
pub const fn is_a_fault_of_the_field(refusal: DeletionRefusal) -> bool {
    matches!(
        refused(refusal),
        Said::Whole(Notice {
            tone: Tone::Danger,
            ..
        })
    )
}

/// The words of a page after the account was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndWords {
    /// The title.
    pub title: Key<NoArgs>,
    /// The sentence under it.
    pub text: Option<Key<NoArgs>>,
    /// The notice under both.
    pub notice: Option<Notice>,
    /// How loud the title is.
    pub tone: Tone,
}

/// The words of `end`.
#[must_use]
pub const fn end(end: DeletionEnd) -> EndWords {
    match end {
        DeletionEnd::KeyStoreAway => EndWords {
            title: delete::REFUSED_TITLE,
            text: None,
            notice: Some(unlock::TEMPORARY),
            tone: Tone::Danger,
        },
        DeletionEnd::NotStarted => EndWords {
            title: delete::REFUSED_TITLE,
            text: Some(delete::REFUSED_TEXT),
            notice: None,
            tone: Tone::Danger,
        },
        DeletionEnd::NotFinished => EndWords {
            title: delete::PARTIAL_TITLE,
            text: Some(delete::PARTIAL_TEXT),
            notice: None,
            tone: Tone::Danger,
        },
        DeletionEnd::Left(left) => EndWords {
            title: delete::LEFT_TITLE,
            text: Some(delete::LEFT_GONE),
            notice: Some(Notice::warn(
                delete::LEFT_WHAT,
                match left {
                    LeftBehind::KeyStoreEntry => delete::LEFT_ENTRY,
                    LeftBehind::KeyStoreNote => delete::LEFT_FILE,
                    LeftBehind::DamagedNote => delete::LEFT_DAMAGED,
                },
            )),
            tone: Tone::Warn,
        },
    }
}

/// The words of `ended`, the end of a deletion of what a stopped one left. They
/// say nothing of the messages: the file with them may only have been moved.
#[must_use]
pub const fn remains(ended: RemainsEnd) -> EndWords {
    match ended {
        RemainsEnd::OpenElsewhere => EndWords {
            title: delete::PARTIAL_TITLE,
            text: None,
            notice: Some(unlock::OPEN_ELSEWHERE_NOTICE),
            tone: Tone::Danger,
        },
        RemainsEnd::Left(left) => EndWords {
            text: Some(stopped::LEFT_GONE),
            ..end(DeletionEnd::Left(left))
        },
        RemainsEnd::NotFinished => end(DeletionEnd::NotFinished),
    }
}

/// The words of `ended`, the end of the deletion of a restore that was not
/// finished. The files of that restore are gone when something else is left.
#[must_use]
pub const fn unfinished_restore(ended: DeletionEnd) -> EndWords {
    match ended {
        DeletionEnd::Left(_) => EndWords {
            text: Some(restore::GIVE_UP_LEFT_GONE),
            ..end(ended)
        },
        DeletionEnd::KeyStoreAway | DeletionEnd::NotStarted | DeletionEnd::NotFinished => {
            end(ended)
        }
    }
}
