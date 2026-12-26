// SPDX-License-Identifier: AGPL-3.0-only
//! A restore never runs in a folder that holds account data, and no account is
//! made in one that cannot take it. This is the screen that says so, before a
//! node, a password or a seed is asked, and tells how to start the app with a new
//! folder.
//!
//! Nothing starts from here: the backend is not called and no file changes. The
//! one way on is "Back", to the screen the person came from, as it was. Only an
//! open password form comes back empty.

use super::{Restore, RestoreEvent, to};
use crate::model::first_run::{
    Existing, FolderPage, Next, Refusal, Session, Stage, Step, Unlock, Welcome,
};
use crate::port::first_run::{RestoreFault, RestoreLeft};

/// The screen that led here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CameFrom {
    /// "I already have an account".
    ExistingAccount,
    /// The unlock gate, in this state.
    Unlock(Unlock),
    /// The page of a folder that takes no new account.
    Folder(FolderPage),
    /// A restore that was kept and may never end, with why.
    Endless(RestoreFault),
}

/// To the screen that says how to restore in a new folder.
pub(in crate::model::first_run) fn shown(from: CameFrom, session: &Session) -> Next {
    to(Restore::NewFolder { from }, session)
}

/// The events of that screen.
pub(super) fn on(from: &CameFrom, session: &Session, event: &RestoreEvent) -> Step {
    match event {
        RestoreEvent::BackPressed => Ok(Next::to(
            match from {
                CameFrom::ExistingAccount => Stage::ExistingAccount(Existing::Choosing),
                CameFrom::Unlock(unlock) => Stage::Unlock(*unlock),
                CameFrom::Folder(page) => Stage::Welcome(Welcome::Folder(*page)),
                CameFrom::Endless(fault) => Stage::Restore(Restore::Failed {
                    fault: fault.clone(),
                    left: RestoreLeft::Kept,
                }),
            },
            session,
        )),
        RestoreEvent::Submitted
        | RestoreEvent::RevealToggled
        | RestoreEvent::SeedRead(_)
        | RestoreEvent::Looked(_)
        | RestoreEvent::ConfirmPressed
        | RestoreEvent::TryAgainPressed
        | RestoreEvent::AnotherNodePressed
        | RestoreEvent::Ended(_)
        | RestoreEvent::SessionOpened(_)
        | RestoreEvent::FinishPressed
        | RestoreEvent::TypeAgainPressed
        | RestoreEvent::BackToStartPressed
        | RestoreEvent::NewFolderPressed
        | RestoreEvent::GiveUp(_)
        | RestoreEvent::GaveUp(_) => Err(Refusal::Unexpected),
    }
}
