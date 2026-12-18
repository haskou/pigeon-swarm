// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing: the profile is made, the account is published on the node and
//! opened for the last step. Each of the three takes seconds, so each has a
//! busy state, and each has its fault state.
//!
//! The only way in is a matched group on the check stage.
//!
//! A creation that fails uses up the confirmed seed: the account library
//! takes it by value. So the way on from a failed creation is a new seed,
//! never a second try with the same one. Where no new seed can help (the
//! folder, the build or the key store has to change) the setup ends with the
//! fault: the backend is told to drop the password at once, and the way on is
//! back to the start. A creation that found no memory goes back to the protect
//! step instead: nothing else has to change, and the password is typed again.
//! A failed open can be tried again as it is: the profile is on this device.
//!
//! A failed publication offers only what can succeed ([`offered_after`]). The
//! first records are signed once, by the creation witness, before the first
//! request leaves. A fault before that (no node, a node that is not the peer
//! of its address) spends nothing: the address field is offered again. A fault
//! after it leaves the records signed and kept, and no publish of this
//! identity can succeed at any node: the setup ends with the fault, the
//! backend drops the password, the seed and the identity at once, and no
//! publish action is offered.

use super::strings;
use super::{
    Effect, Names, Next, Refusal, SeedGate, SeedHistory, Session, Stage, Step, protect, seed,
};
use crate::port::first_run::{
    AccountNumber, CreateFault, FirstRecords, LowerTierChoice, NodeAddress, NodeEntry, NodeRefusal,
    ProtectRefusal, PublishFailure, PublishFault, SessionFault, Tier,
};

/// The finishing stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finishing {
    /// The backend makes the profile.
    Creating,
    /// The backend publishes the account on the node.
    Publishing,
    /// The backend opens the account.
    Opening,
    /// The profile was not made. The seed of this attempt is used up.
    CreateFailed {
        /// Why.
        fault: CreateFault,
        /// The question "Use password only?" is open over the screen.
        dialog: bool,
    },
    /// The account was not published and nothing was signed. The profile
    /// exists on this device, and a publish can still succeed.
    NodeFault {
        /// Why.
        fault: PublishFault,
        /// What the address field holds when the screen is drawn.
        entry: NodeEntry,
        /// Why the last typed address was refused.
        problem: Option<NodeRefusal>,
    },
    /// The first records are signed and kept on this device, and the node did
    /// not confirm them. No publish of this identity can succeed.
    NotPublishable {
        /// Why the node did not confirm the account.
        fault: PublishFault,
    },
    /// The account was published and could not be opened.
    OpenFailed(SessionFault),
}

/// What the screen offers after a publication that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// The address field and "Connect": this node again, or another.
    AnAddress,
    /// No publish action: the setup ends with the fault.
    NoPublishAction,
}

/// What can succeed after a failed publication that left `records`. The first
/// records are signed once: while nothing is signed any address can be
/// published to, whatever the fault was; once signed no publish of this
/// identity can succeed, so none is offered.
#[must_use]
pub const fn offered_after(records: FirstRecords) -> Offered {
    match records {
        FirstRecords::NotSigned => Offered::AnAddress,
        FirstRecords::Signed => Offered::NoPublishAction,
    }
}

/// What can happen while the account is finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinishingEvent {
    /// The backend made the profile, or could not.
    ProfileCreated(Result<Tier, CreateFault>),
    /// The backend published the account, or could not.
    Published(Result<(), PublishFailure>),
    /// The backend opened the account, or could not.
    SessionOpened(Result<AccountNumber, SessionFault>),
    /// "Show a new seed", after a creation that failed.
    NewSeedPressed,
    /// "Try again", after an open that failed.
    RetryPressed,
    /// "Use password only instead", after a creation the key store stopped.
    LowerTierAsked,
    /// "Use password only", in the question.
    LowerTierConfirmed,
    /// "Cancel", the close button or the backdrop of the question.
    LowerTierCancelled,
    /// "Back to the start", after a creation that no new seed can follow.
    BackToStartPressed,
    /// "Close Pigeon Swarm", after a publication that cannot be sent again.
    ClosePressed,
    /// "Connect", with the address typed after a failed publication.
    NodeSubmitted(NodeEntry),
    /// The backend checked that address.
    NodeChecked(Result<NodeAddress, NodeRefusal>),
}

/// `true` when a new seed can lead to an account after `fault`. The other
/// faults do not go away with a new seed: the folder, the build or the key
/// store has to change first.
#[must_use]
pub const fn can_start_again(fault: CreateFault) -> bool {
    match fault {
        CreateFault::NotConfirmed
        | CreateFault::ProfileOpenElsewhere
        | CreateFault::KeyStoreTemporary
        | CreateFault::MemoryShort { .. }
        | CreateFault::AllocFailed
        | CreateFault::Unclassified => true,
        CreateFault::ProfileExists
        | CreateFault::TargetRefused
        | CreateFault::IncompleteCreation
        | CreateFault::KeyStoreLost => false,
    }
}

/// `true` for the creation fault that offers the lower level of protection: a
/// key store that cannot answer now.
#[must_use]
pub const fn offers_lower_tier(fault: CreateFault) -> bool {
    match fault {
        CreateFault::KeyStoreTemporary => true,
        CreateFault::NotConfirmed
        | CreateFault::ProfileExists
        | CreateFault::ProfileOpenElsewhere
        | CreateFault::TargetRefused
        | CreateFault::IncompleteCreation
        | CreateFault::KeyStoreLost
        | CreateFault::MemoryShort { .. }
        | CreateFault::AllocFailed
        | CreateFault::Unclassified => false,
    }
}

/// The finishing events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: FinishingEvent) -> Step {
    match stage {
        Stage::Finishing(phase) => on(phase, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(state: &Finishing, session: &Session, event: FinishingEvent) -> Step {
    match state {
        Finishing::Creating => match event {
            FinishingEvent::ProfileCreated(result) => Ok(on_created(result, session)),
            FinishingEvent::Published(_)
            | FinishingEvent::SessionOpened(_)
            | FinishingEvent::NodeChecked(_) => Err(Refusal::Unexpected),
            FinishingEvent::NewSeedPressed
            | FinishingEvent::RetryPressed
            | FinishingEvent::LowerTierAsked
            | FinishingEvent::LowerTierConfirmed
            | FinishingEvent::LowerTierCancelled
            | FinishingEvent::BackToStartPressed
            | FinishingEvent::ClosePressed
            | FinishingEvent::NodeSubmitted(_) => Err(Refusal::Busy),
        },
        Finishing::Publishing => match event {
            FinishingEvent::Published(result) => Ok(on_published(result, session)),
            FinishingEvent::ProfileCreated(_)
            | FinishingEvent::SessionOpened(_)
            | FinishingEvent::NodeChecked(_) => Err(Refusal::Unexpected),
            FinishingEvent::NewSeedPressed
            | FinishingEvent::RetryPressed
            | FinishingEvent::LowerTierAsked
            | FinishingEvent::LowerTierConfirmed
            | FinishingEvent::LowerTierCancelled
            | FinishingEvent::BackToStartPressed
            | FinishingEvent::ClosePressed
            | FinishingEvent::NodeSubmitted(_) => Err(Refusal::Busy),
        },
        Finishing::Opening => match event {
            FinishingEvent::SessionOpened(result) => Ok(on_opened(result, session)),
            FinishingEvent::ProfileCreated(_)
            | FinishingEvent::Published(_)
            | FinishingEvent::NodeChecked(_) => Err(Refusal::Unexpected),
            FinishingEvent::NewSeedPressed
            | FinishingEvent::RetryPressed
            | FinishingEvent::LowerTierAsked
            | FinishingEvent::LowerTierConfirmed
            | FinishingEvent::LowerTierCancelled
            | FinishingEvent::BackToStartPressed
            | FinishingEvent::ClosePressed
            | FinishingEvent::NodeSubmitted(_) => Err(Refusal::Busy),
        },
        Finishing::CreateFailed { fault, dialog } => {
            on_create_failed(*fault, *dialog, session, &event)
        }
        Finishing::NodeFault { fault, entry, .. } => on_node_fault(*fault, entry, session, event),
        Finishing::NotPublishable { .. } => on_not_publishable(&event),
        Finishing::OpenFailed(_) => on_open_failed(session, &event),
    }
}

/// To the finishing state `state`, with the session as it is.
fn finishing(state: Finishing, session: &Session) -> Next {
    Next::to(Stage::Finishing(state), session)
}

fn on_created(result: Result<Tier, CreateFault>, session: &Session) -> Next {
    match result {
        Ok(tier) => {
            let mut session = session.clone();
            session.tier = Some(tier);
            publishing(&session)
        }
        // No memory: the step before asks for the password again, with a new seed to
        // follow. Nothing was written.
        Err(CreateFault::MemoryShort { needed, available }) => protect::after_a_memory_refusal(
            ProtectRefusal::MemoryShort { needed, available },
            session,
        ),
        Err(CreateFault::AllocFailed) => {
            protect::after_a_memory_refusal(ProtectRefusal::AllocFailed, session)
        }
        Err(fault) => {
            let failed = finishing(
                Finishing::CreateFailed {
                    fault,
                    dialog: false,
                },
                session,
            );
            if can_start_again(fault) {
                // The password is used again with the next seed.
                failed
            } else {
                // The setup ends here. The password the backend kept can
                // never be used again: it goes now, not with the program.
                failed.then(Effect::CancelSetup)
            }
        }
    }
}

/// To the publication on the node of the session. A session without a node
/// cannot be reached through the flow; it asks for an address instead of
/// publishing to one nobody typed.
fn publishing(session: &Session) -> Next {
    match session.node() {
        Some(node) => finishing(Finishing::Publishing, session).then(Effect::Publish(node.clone())),
        None => finishing(
            Finishing::NodeFault {
                fault: PublishFault::AddressRefused,
                entry: NodeEntry::typed(String::new()),
                problem: None,
            },
            session,
        ),
    }
}

fn on_published(result: Result<(), PublishFailure>, session: &Session) -> Next {
    match result {
        Ok(()) => finishing(Finishing::Opening, session).then(Effect::OpenSession),
        Err(failure) => match offered_after(failure.records) {
            Offered::AnAddress => finishing(
                Finishing::NodeFault {
                    fault: failure.fault,
                    entry: session
                        .node()
                        .map_or_else(|| NodeEntry::typed(String::new()), NodeEntry::from),
                    problem: None,
                },
                session,
            ),
            // The setup ends: the password, the seed and the identity can
            // never publish again, so they go now. No file is removed.
            Offered::NoPublishAction => finishing(
                Finishing::NotPublishable {
                    fault: failure.fault,
                },
                session,
            )
            .then(Effect::CancelSetup),
        },
    }
}

fn on_opened(result: Result<AccountNumber, SessionFault>, session: &Session) -> Next {
    match result {
        Ok(number) => {
            let mut session = session.clone();
            session.account_number = Some(number);
            Next::to(Stage::Names(Names::editing()), &session)
        }
        Err(fault) => finishing(Finishing::OpenFailed(fault), session),
    }
}

fn on_create_failed(
    fault: CreateFault,
    dialog: bool,
    session: &Session,
    event: &FinishingEvent,
) -> Step {
    let failed = |dialog| Finishing::CreateFailed { fault, dialog };
    match event {
        FinishingEvent::NewSeedPressed if can_start_again(fault) && !dialog => {
            // The seed of the failed attempt is gone; the gate says so.
            Ok(Next::to(Stage::SeedGate(SeedGate::idle()), session)
                .keeping(session.with_seed_history(SeedHistory::Discarded))
                .then(Effect::DiscardSeed))
        }
        FinishingEvent::LowerTierAsked if offers_lower_tier(fault) && !dialog => {
            Ok(finishing(failed(true), session))
        }
        FinishingEvent::LowerTierCancelled if dialog => Ok(finishing(failed(false), session)),
        FinishingEvent::LowerTierConfirmed if dialog => {
            // Only this sets the lower level.
            let mut chosen = session.clone();
            chosen.lower_tier = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
            Ok(finishing(failed(false), &chosen))
        }
        FinishingEvent::BackToStartPressed if !can_start_again(fault) && !dialog => {
            // The stop of the setup. The backend dropped the password when
            // the fault came; the stop tells it again, which costs nothing.
            Ok(seed::stopped(session, SeedHistory::Discarded))
        }
        FinishingEvent::NewSeedPressed
        | FinishingEvent::LowerTierAsked
        | FinishingEvent::LowerTierCancelled
        | FinishingEvent::LowerTierConfirmed
        | FinishingEvent::BackToStartPressed
        | FinishingEvent::ClosePressed
        | FinishingEvent::RetryPressed
        | FinishingEvent::NodeSubmitted(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SessionOpened(_)
        | FinishingEvent::NodeChecked(_) => Err(Refusal::Unexpected),
    }
}

fn on_node_fault(
    fault: PublishFault,
    entry: &NodeEntry,
    session: &Session,
    event: FinishingEvent,
) -> Step {
    match event {
        FinishingEvent::NodeSubmitted(typed) => Ok(finishing(
            Finishing::NodeFault {
                fault,
                entry: typed.clone(),
                problem: None,
            },
            session,
        )
        .then(Effect::CheckNodeAgain(typed))),
        FinishingEvent::NodeChecked(Ok(address)) => {
            let mut session = session.clone();
            session.node = Some(address);
            Ok(publishing(&session))
        }
        FinishingEvent::NodeChecked(Err(refusal)) => Ok(finishing(
            Finishing::NodeFault {
                fault,
                entry: entry.clone(),
                problem: Some(refusal),
            },
            session,
        )),
        FinishingEvent::NewSeedPressed
        | FinishingEvent::RetryPressed
        | FinishingEvent::LowerTierAsked
        | FinishingEvent::LowerTierConfirmed
        | FinishingEvent::LowerTierCancelled
        | FinishingEvent::BackToStartPressed
        | FinishingEvent::ClosePressed
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SessionOpened(_) => Err(Refusal::Unexpected),
    }
}

/// The screen offers no publish action. "Close Pigeon Swarm" is the one
/// control, and it is not built yet.
fn on_not_publishable(event: &FinishingEvent) -> Step {
    match event {
        // Not built yet: close the app from this screen.
        FinishingEvent::ClosePressed => Err(Refusal::NotBuilt(strings::finishing::CLOSE_APP)),
        FinishingEvent::NewSeedPressed
        | FinishingEvent::RetryPressed
        | FinishingEvent::LowerTierAsked
        | FinishingEvent::LowerTierConfirmed
        | FinishingEvent::LowerTierCancelled
        | FinishingEvent::BackToStartPressed
        | FinishingEvent::NodeSubmitted(_)
        | FinishingEvent::NodeChecked(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SessionOpened(_) => Err(Refusal::Unexpected),
    }
}

fn on_open_failed(session: &Session, event: &FinishingEvent) -> Step {
    match event {
        FinishingEvent::RetryPressed => {
            Ok(finishing(Finishing::Opening, session).then(Effect::OpenSession))
        }
        FinishingEvent::NewSeedPressed
        | FinishingEvent::LowerTierAsked
        | FinishingEvent::LowerTierConfirmed
        | FinishingEvent::LowerTierCancelled
        | FinishingEvent::BackToStartPressed
        | FinishingEvent::ClosePressed
        | FinishingEvent::NodeSubmitted(_)
        | FinishingEvent::NodeChecked(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SessionOpened(_) => Err(Refusal::Unexpected),
    }
}
