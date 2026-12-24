// SPDX-License-Identifier: AGPL-3.0-only
//! The pages of a profile folder that holds no account to open and takes no new
//! one. What the folder holds picks the page, never an earlier step of the flow.
//!
//! | Page | Its ways on |
//! |---|---|
//! | the key file alone | "Keep it", "Delete what is left" |
//! | the deletion ended | the folder again, or the app closes |
//! | a key file that cannot be used, a database alone | a new folder, close |
//! | a folder that cannot be read | the folder again, a new folder, close |
//! | no folder | close |
//!
//! One press leads to a deletion: the answer to the question about the key file
//! alone. A folder that cannot be read has no such question, for nothing is
//! known about it.

use super::{Welcome, looking};
use crate::model::first_run::restore::new_folder;
use crate::model::first_run::{CameFrom, Deleted, Effect, Next, Refusal, Session, Stage, Step};
use crate::port::deletion::{RemainsEnd, RemainsFault};

/// The page of such a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderPage {
    /// The key file is there and the database is not: the question.
    KeyFileAlone {
        /// The question was just drawn: the answer that deletes is not taken.
        waiting: bool,
    },
    /// "Keep it" was pressed: only the close button is left.
    KeyFileKept,
    /// What is left is being deleted.
    Deleting,
    /// The deletion ended, and not with everything gone.
    Ended(RemainsEnd),
    /// The key file cannot be used by this version.
    UnusableKeyFile,
    /// The database is there and the key file is not.
    DatabaseAlone,
    /// The folder cannot be read.
    NotRead,
    /// The folder is not there.
    Missing,
}

/// What can happen on such a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderEvent {
    /// The question stood long enough to be read.
    QuestionStood,
    /// "Keep it".
    KeepPressed,
    /// "Delete what is left".
    DeletePressed,
    /// The answer of the deletion.
    Deleted(Result<(), RemainsFault>),
    /// "Try again" and, after a deletion that left something, "Continue": the
    /// folder is read again.
    ReadAgainPressed,
    /// The way to a new profile folder, for a restore or for any account.
    NewFolderPressed,
    /// "Close Pigeon Swarm".
    ClosePressed,
}

impl FolderPage {
    /// Whether "Try again" can change what the page says.
    #[must_use]
    pub const fn offers_again(self) -> bool {
        match self {
            Self::Ended(RemainsEnd::OpenElsewhere | RemainsEnd::NotFinished) | Self::NotRead => {
                true
            }
            Self::Ended(RemainsEnd::Left(_))
            | Self::KeyFileAlone { .. }
            | Self::KeyFileKept
            | Self::Deleting
            | Self::UnusableKeyFile
            | Self::DatabaseAlone
            | Self::Missing => false,
        }
    }

    /// Whether the app goes on from the page with no other try.
    #[must_use]
    pub const fn offers_continue(self) -> bool {
        match self {
            Self::Ended(RemainsEnd::Left(_)) => true,
            Self::Ended(RemainsEnd::OpenElsewhere | RemainsEnd::NotFinished)
            | Self::KeyFileAlone { .. }
            | Self::KeyFileKept
            | Self::Deleting
            | Self::UnusableKeyFile
            | Self::DatabaseAlone
            | Self::NotRead
            | Self::Missing => false,
        }
    }

    /// Whether the page leads to a new profile folder.
    #[must_use]
    pub const fn offers_a_new_folder(self) -> bool {
        match self {
            Self::UnusableKeyFile | Self::DatabaseAlone | Self::NotRead => true,
            Self::KeyFileAlone { .. }
            | Self::KeyFileKept
            | Self::Deleting
            | Self::Ended(_)
            | Self::Missing => false,
        }
    }

    /// Whether the page has the button that closes the app.
    #[must_use]
    pub const fn offers_close(self) -> bool {
        match self {
            Self::Ended(_) => !self.offers_continue(),
            Self::KeyFileKept
            | Self::UnusableKeyFile
            | Self::DatabaseAlone
            | Self::NotRead
            | Self::Missing => true,
            Self::KeyFileAlone { .. } | Self::Deleting => false,
        }
    }
}

/// The step for `event` on the page `page`.
pub(super) fn on(page: FolderPage, session: &Session, event: FolderEvent) -> Step {
    let to = |page| Next::to(Stage::Welcome(Welcome::Folder(page)), session);
    match (page, event) {
        (FolderPage::Deleting, FolderEvent::Deleted(answer)) => Ok(match answer {
            Ok(()) => looking(Welcome::Opening, &Session::after_deletion(Deleted::Remains)),
            Err(RemainsFault::NotAlone) => looking(Welcome::Opening, session),
            Err(RemainsFault::Ended(end)) => to(FolderPage::Ended(end)),
        }),
        (
            FolderPage::Deleting,
            FolderEvent::QuestionStood
            | FolderEvent::KeepPressed
            | FolderEvent::DeletePressed
            | FolderEvent::ReadAgainPressed
            | FolderEvent::NewFolderPressed
            | FolderEvent::ClosePressed,
        )
        | (FolderPage::KeyFileAlone { waiting: true }, FolderEvent::DeletePressed) => {
            Err(Refusal::Busy)
        }
        (FolderPage::KeyFileAlone { waiting: false }, FolderEvent::DeletePressed) => {
            Ok(to(FolderPage::Deleting).then(Effect::DeleteRemains))
        }
        (FolderPage::KeyFileAlone { .. }, FolderEvent::QuestionStood) => {
            Ok(to(FolderPage::KeyFileAlone { waiting: false }))
        }
        // It is taken during the wait too: it changes no file.
        (FolderPage::KeyFileAlone { .. }, FolderEvent::KeepPressed) => {
            Ok(to(FolderPage::KeyFileKept))
        }
        (_, FolderEvent::ReadAgainPressed) if page.offers_again() || page.offers_continue() => {
            Ok(looking(Welcome::Opening, session))
        }
        (_, FolderEvent::NewFolderPressed) if page.offers_a_new_folder() => {
            Ok(new_folder::shown(CameFrom::Folder(page), session))
        }
        (_, FolderEvent::ClosePressed) if page.offers_close() => {
            Ok(to(page).then(Effect::CloseApp))
        }
        (
            _,
            FolderEvent::QuestionStood
            | FolderEvent::KeepPressed
            | FolderEvent::DeletePressed
            | FolderEvent::Deleted(_)
            | FolderEvent::ReadAgainPressed
            | FolderEvent::NewFolderPressed
            | FolderEvent::ClosePressed,
        ) => Err(Refusal::Unexpected),
    }
}
