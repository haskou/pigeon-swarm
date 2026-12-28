// SPDX-License-Identifier: AGPL-3.0-only
//! The restore itself, after the person confirmed the account, and one that
//! stopped half way.
//!
//! Rules of this file:
//!
//! - "Restored" is reached only from [`RestoreEnd::Restored`], the answer of
//!   the account library, and a restored account that does not open is not a
//!   restore that failed.
//! - What is left on this computer decides the way on, and the fault only the
//!   words. With nothing left the seed is typed again, or the person goes back.
//!   With something kept the way on is to finish it, at another node where this
//!   one cannot, or to give it up where nothing can. A folder that got another
//!   account in the meantime takes no restore, so that fault leads back to the
//!   start.
//! - A restore that is finished asks for its node first, with the one it began
//!   with in the field, then for the seed. The password is still held: no step
//!   asks for it.
//! - A stopped restore that was removed starts again at the seed, with the
//!   reason over the field.

use super::super::node::listed_entry;
use super::super::{
    Effect, Next, NodeForm, NodeStep, Ready, ReadyFor, ReadyPhase, Refusal, SeedHistory, Session,
    Setup, Stage, Step, finishing, protect, seed, welcome,
};
use super::give_up::{self, GivingUp};
use super::new_folder::{self, CameFrom};
use super::{Restore, RestoreEvent, SeedForm, refused_while_busy, to, to_the_field};
use crate::model::removed::deletion::DeletionEvent;
use crate::port::first_run::{
    AccountNumber, GiveUpCause, NodeEntry, RemovedBecause, RestoreEnd, RestoreFailure,
    RestoreFault, RestoreLeft, SavedNode, SessionFault, Tier,
};

/// The events of the states this file has. Any other state has none here.
pub(super) fn on(state: &Restore, session: &Session, event: RestoreEvent) -> Step {
    match state {
        Restore::Stopped { listed } => {
            let RestoreEvent::FinishPressed = event else {
                return Err(Refusal::Unexpected);
            };
            Ok(to_its_node(listed_entry(listed.as_ref()), session))
        }
        Restore::Restoring => {
            let RestoreEvent::Ended(answer) = event else {
                return Err(refused_while_busy(&event));
            };
            Ok(ended(answer, session))
        }
        Restore::Failed { fault, left } => on_failed(fault, *left, session, &event),
        Restore::OpeningSession => {
            let RestoreEvent::SessionOpened(answer) = event else {
                return Err(refused_while_busy(&event));
            };
            session_opened(answer, session)
        }
        Restore::SessionFailed(_) => {
            let RestoreEvent::TryAgainPressed = event else {
                return Err(Refusal::Unexpected);
            };
            Ok(opening(session))
        }
        Restore::Form(_)
        | Restore::Reading
        | Restore::Looking { .. }
        | Restore::Found { .. }
        | Restore::NoAccount { .. }
        | Restore::NodeProblem { .. }
        | Restore::GiveUp(_)
        | Restore::NewFolder { .. } => Err(Refusal::Unexpected),
    }
}

/// To the first screen of a restore that an unlock found stopped. `tier` is the
/// level the gate showed, and `listed` the first node of the settings file. The
/// profile exists, so a level that nobody named is one that is not known.
pub(in crate::model::first_run) fn stopped(
    listed: Option<SavedNode>,
    tier: Option<Tier>,
    session: &Session,
) -> Next {
    let mut session = session.unlocked().leading_to(Setup::StoppedRestore);
    session.tier = Some(tier.unwrap_or(Tier::Unrecognised));
    to(Restore::Stopped { listed }, &session)
}

/// To the node step of a restore that is finished, with `entry` in its field.
fn to_its_node(entry: NodeEntry, session: &Session) -> Next {
    Next::to(
        Stage::Node(NodeStep::for_the_stopped_restore(entry)),
        &session.leading_to(Setup::StoppedRestore),
    )
}

/// `true` when a restore that was kept may never end. The words of the cause say
/// so, no line promises that it can be finished later, and the way to a new
/// folder stands beside the way on.
#[must_use]
pub const fn may_never_end(fault: &RestoreFault) -> bool {
    match fault {
        RestoreFault::Stuck
        | RestoreFault::LastStepRefused
        | RestoreFault::DeviceNotListed
        | RestoreFault::DeviceRemoved
        | RestoreFault::RemovalNotShown => true,
        RestoreFault::DevicesChanged
        | RestoreFault::ListNotTaken
        | RestoreFault::ProfileExists
        | RestoreFault::OpenElsewhere
        | RestoreFault::OtherAccount
        | RestoreFault::OtherNode { .. }
        | RestoreFault::Memory
        | RestoreFault::KeyStoreTemporary
        | RestoreFault::KeyStoreUnusable
        | RestoreFault::NoProfile
        | RestoreFault::Node(_)
        | RestoreFault::Unclassified => false,
    }
}

/// Why the person can give up the restore that `fault` left as `left`, when the
/// steps lead to `setup`. `None` offers nothing.
///
/// Two faults prove a cause of their own. After a try to give it up that did not
/// end for another reason, the cause of that try stays. A list that does not show
/// this device, or not that it was removed, is no proof: the node can hide the
/// list for a time.
#[must_use]
pub const fn offers_to_give_up(
    fault: &RestoreFault,
    left: RestoreLeft,
    setup: Setup,
) -> Option<GiveUpCause> {
    if matches!(left, RestoreLeft::Nothing) {
        return None;
    }
    match fault {
        RestoreFault::Stuck => Some(GiveUpCause::Stuck),
        RestoreFault::DeviceRemoved => Some(GiveUpCause::DeviceRemoved),
        RestoreFault::DeviceNotListed
        | RestoreFault::RemovalNotShown
        | RestoreFault::LastStepRefused
        | RestoreFault::ProfileExists
        | RestoreFault::NoProfile => None,
        RestoreFault::DevicesChanged
        | RestoreFault::ListNotTaken
        | RestoreFault::OpenElsewhere
        | RestoreFault::OtherAccount
        | RestoreFault::OtherNode { .. }
        | RestoreFault::Memory
        | RestoreFault::KeyStoreTemporary
        | RestoreFault::KeyStoreUnusable
        | RestoreFault::Node(_)
        | RestoreFault::Unclassified => match setup {
            Setup::GivingUp(cause) => Some(cause),
            Setup::NewAccount | Setup::Restore | Setup::StoppedRestore => None,
        },
    }
}

/// What the end of a restore leads to. After each of them but one the folder
/// holds a profile of the restore or nothing.
pub(super) fn ended(answer: Result<RestoreEnd, RestoreFailure>, session: &Session) -> Next {
    match answer {
        Ok(RestoreEnd::Restored(tier)) => {
            let mut session = session.clone();
            session.tier = Some(tier);
            opening(&session)
        }
        Ok(RestoreEnd::Removed(because)) => removed(because, session),
        Ok(RestoreEnd::CanGiveUp(why)) => to(Restore::GiveUp(GivingUp::opened(why)), session),
        // The folder holds no account, but what an unfinished setup left: the
        // person starts from the welcome. This restore made no seed, so the next
        // gate names no notes.
        Err(RestoreFailure {
            fault: RestoreFault::NoProfile,
            ..
        }) => {
            let session = session.after_stop(SeedHistory::First);
            welcome::interrupted(&session)
                .keeping(session)
                .then(Effect::CancelSetup)
        }
        Err(RestoreFailure { fault, left }) => {
            let setup = match left {
                RestoreLeft::Nothing => Setup::Restore,
                // The next node is asked for its proof again before anything is
                // offered.
                RestoreLeft::Kept if fault == RestoreFault::RemovalNotShown => {
                    Setup::StoppedRestore
                }
                RestoreLeft::Kept => match session.setup() {
                    giving_up @ Setup::GivingUp(_) => giving_up,
                    Setup::NewAccount | Setup::Restore | Setup::StoppedRestore => {
                        Setup::StoppedRestore
                    }
                },
            };
            let mut session = session.leading_to(setup);
            session.tier = match left {
                RestoreLeft::Nothing => None,
                // The profile stays, so a level that nobody named is one that is
                // not known.
                RestoreLeft::Kept => Some(session.tier.unwrap_or(Tier::Unrecognised)),
            };
            to(Restore::Failed { fault, left }, &session)
        }
    }
}

/// To the seed again: nothing of the restore that had stopped is left, and the
/// next one makes a new profile under the same password.
fn removed(because: RemovedBecause, session: &Session) -> Next {
    let mut session = session.leading_to(Setup::Restore);
    session.tier = None;
    to(
        Restore::Form(SeedForm::after_the_removal(because)),
        &session,
    )
}

/// The account is restored: it opens.
fn opening(session: &Session) -> Next {
    to(Restore::OpeningSession, session).then(Effect::OpenRestored)
}

/// To the last screen once the restored account is open. The node step came
/// first, so the session has a node.
fn session_opened(answer: Result<AccountNumber, SessionFault>, session: &Session) -> Step {
    let number = match answer {
        Ok(number) => number,
        // The next unlock says what the account is.
        Err(SessionFault::PasswordGone) => return Ok(finishing::to_the_password(session)),
        Err(fault @ (SessionFault::KeyStoreTemporary | SessionFault::Unclassified)) => {
            return Ok(to(Restore::SessionFailed(fault), session));
        }
    };
    let node = session.node().cloned().ok_or(Refusal::Unexpected)?;
    let ready = Ready {
        node,
        tier: session.tier().unwrap_or(Tier::Unrecognised),
        account_number: number.clone(),
        username: None,
        account: match session.setup() {
            Setup::GivingUp(_) => ReadyFor::NotGivenUp,
            Setup::NewAccount | Setup::Restore | Setup::StoppedRestore => ReadyFor::RestoredAccount,
        },
        phase: ReadyPhase::Shown,
    };
    let mut session = session.clone();
    session.account_number = Some(number);
    Ok(Next::to(Stage::Ready(ready), &session))
}

fn on_failed(
    fault: &RestoreFault,
    left: RestoreLeft,
    session: &Session,
    event: &RestoreEvent,
) -> Step {
    let offered = offers_to_give_up(fault, left, session.setup());
    let endless = may_never_end(fault) || offered.is_some();
    match (event, WayOn::after(fault, left)) {
        (RestoreEvent::FinishPressed, WayOn::Finish) => {
            Ok(to_its_node(its_node(fault, session), session))
        }
        // This node cannot help, so its address does not come back in the field.
        (RestoreEvent::AnotherNodePressed, WayOn::AnotherNode) => {
            Ok(to_its_node(NodeForm::empty().entry, session))
        }
        (RestoreEvent::NewFolderPressed, WayOn::Finish | WayOn::AnotherNode | WayOn::GiveUp)
            if endless =>
        {
            Ok(new_folder::shown(CameFrom::Endless(fault.clone()), session))
        }
        (
            RestoreEvent::GiveUp(DeletionEvent::OfferPressed),
            WayOn::Finish | WayOn::AnotherNode | WayOn::GiveUp,
        ) if let Some(cause) = offered => Ok(give_up::the_seed_first(cause, session)),
        (RestoreEvent::TypeAgainPressed, WayOn::TypeAgain) => Ok(to_the_field(session)),
        (RestoreEvent::BackPressed, WayOn::TypeAgain) => Ok(protect::typed_again(session)),
        (RestoreEvent::BackToStartPressed, WayOn::Start) => {
            Ok(seed::stopped(session, SeedHistory::First))
        }
        (
            RestoreEvent::Submitted
            | RestoreEvent::RevealToggled
            | RestoreEvent::SeedRead(_)
            | RestoreEvent::Looked(_)
            | RestoreEvent::BackPressed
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
            | RestoreEvent::GaveUp(_),
            WayOn::Finish | WayOn::AnotherNode | WayOn::GiveUp | WayOn::TypeAgain | WayOn::Start,
        ) => Err(Refusal::Unexpected),
    }
}

/// The main way on from a restore that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WayOn {
    /// The folder keeps a part of the account: finish it.
    Finish,
    /// The folder keeps a part of the account, and this node cannot help: choose
    /// another one.
    AnotherNode,
    /// The folder keeps a part of an account this device was removed from: delete
    /// it.
    GiveUp,
    /// Nothing is left: type the seed again, or go back.
    TypeAgain,
    /// Nothing is left, and no seed can be restored in this folder: back to the
    /// start.
    Start,
}

impl WayOn {
    /// The way on after `fault` that left `left`.
    #[must_use]
    pub const fn after(fault: &RestoreFault, left: RestoreLeft) -> Self {
        match left {
            RestoreLeft::Kept => match fault {
                RestoreFault::DeviceRemoved => Self::GiveUp,
                RestoreFault::RemovalNotShown => Self::AnotherNode,
                RestoreFault::DevicesChanged
                | RestoreFault::ListNotTaken
                | RestoreFault::DeviceNotListed
                | RestoreFault::ProfileExists
                | RestoreFault::OpenElsewhere
                | RestoreFault::OtherAccount
                | RestoreFault::OtherNode { .. }
                | RestoreFault::Stuck
                | RestoreFault::LastStepRefused
                | RestoreFault::Memory
                | RestoreFault::KeyStoreTemporary
                | RestoreFault::KeyStoreUnusable
                | RestoreFault::NoProfile
                | RestoreFault::Node(_)
                | RestoreFault::Unclassified => Self::Finish,
            },
            RestoreLeft::Nothing if matches!(fault, RestoreFault::ProfileExists) => Self::Start,
            RestoreLeft::Nothing => Self::TypeAgain,
        }
    }
}

/// The node in the field of a restore that is finished after `fault`: the one
/// the fault names, or the one of the last try.
fn its_node(fault: &RestoreFault, session: &Session) -> NodeEntry {
    let node = if let RestoreFault::OtherNode { node, .. } = fault {
        Some(node)
    } else {
        session.node()
    };
    node.map_or_else(|| NodeForm::empty().entry, NodeEntry::from)
}
