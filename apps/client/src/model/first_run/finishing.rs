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
//! A failed publication offers only what can succeed. The first records are
//! signed once, by the creation witness, before the first request leaves. A
//! fault before that (no node, a node that is not the peer of its address)
//! spends nothing: the address field is offered again. After it the backend
//! opens the account again and says what the disk holds: an account that is
//! not finished (`unfinished`), the same answer an unlock gives after a
//! restart.
//!
//! An account that is not confirmed goes to one node only, the one its records
//! are signed for. Its screen sends them again on a press and never alone, to
//! the address it shows or to another address of the same node. A node that
//! proves another id is refused on the form, before anything is saved; the
//! account library refuses it again.
//!
//! An account that was never signed offers nothing to send. It offers to make
//! a new account, which first removes this one from the folder: the person is
//! asked, and only the confirmed answer removes. What the folder holds
//! afterwards decides the way on, and no kind of error does. An account that
//! exists can read as never signed (an older copy of the folder), so no state
//! here says that the seed is worth nothing, and the flow goes on without the
//! words about worthless notes.

use super::node::{FormWork, NodeForm, NodeFormEvent, NodePhase, NodeSite, NodeStep};
use super::strings;
use super::unlock::after_fault;
use super::{
    Effect, Names, Next, Refusal, SeedGate, SeedHistory, Session, Stage, Step, Unlock, UnlockState,
    protect, seed,
};
use crate::port::first_run::{
    AccountNumber, AfterPublish, CreateFault, Leftover, LowerTierChoice, NodeAddress, NodeEntry,
    NodeRefusal, ProtectRefusal, PublishFailure, PublishFault, SendAgainFault, SessionFault, Tier,
    Unfinished, Unsendable,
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
        /// The node form: the field, the check and the save.
        form: NodeForm,
    },
    /// The first records are signed and kept on this device, and the node they
    /// are signed for did not confirm them. They can be sent to it again.
    NotConfirmed {
        /// Why the last send did not end with a confirmation; `None` when an
        /// unlock found the account like this.
        fault: Option<PublishFault>,
        /// The address of the node the records are signed for.
        node: NodeAddress,
        /// The form for another address of the same node, when it is open.
        form: Option<NodeForm>,
    },
    /// The backend sends the kept records again.
    SendingAgain {
        /// The address they go to.
        node: NodeAddress,
    },
    /// The node confirmed the records that were sent again; the backend opens
    /// the account.
    OpeningSent,
    /// The kept records can never be sent from this device again.
    Unsendable {
        /// Why.
        why: Unsendable,
        /// The address of the node the records are signed for.
        node: NodeAddress,
    },
    /// Nothing was signed for this account, as far as this device knows, and
    /// nothing can be any more.
    NeverSigned,
    /// The question over [`Finishing::NeverSigned`]: remove this account from
    /// the folder?
    AskingToRemove {
        /// The question was just drawn, and "Remove it and make a new account"
        /// does nothing yet. That button can lie where the one that opened the
        /// question was: without a wait the second press of a double click
        /// would remove an account nobody was asked about.
        waiting: bool,
    },
    /// The backend removes the account that was never signed.
    Removing,
    /// The removal ended, and this is still there.
    NotAllRemoved(Leftover),
    /// The account was published and could not be opened.
    OpenFailed(SessionFault),
}

/// What can happen while the account is finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinishingEvent {
    /// The backend made the profile, or could not.
    ProfileCreated(Result<Tier, CreateFault>),
    /// The backend published the account, or could not.
    Published(Result<(), PublishFailure>),
    /// The node confirmed the records that were sent again, or did not.
    SentAgain(Result<Tier, SendAgainFault>),
    /// The backend removed the account that was never signed; `Err` is what
    /// the folder still holds.
    Removed(Result<(), Leftover>),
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
    /// "Close Pigeon Swarm", on the screens of an account that is not
    /// finished.
    ClosePressed,
    /// "Try this node again", for an account the node did not confirm.
    SendAgainPressed,
    /// "This node has another address".
    OtherAddressPressed,
    /// "Back", on the form for another address of the node.
    AddressBackPressed,
    /// "Make a new account", for an account that was never signed.
    NewAccountPressed,
    /// "Keep it", the close button, the backdrop or the Escape key of the
    /// question.
    KeepPressed,
    /// "Remove it and make a new account", in the question.
    RemovePressed,
    /// The question stood for the wait of its answer.
    QuestionStood,
    /// "Continue", after a removal that left something.
    ContinuePressed,
    /// An event of the node form: after a failed publication, or for another
    /// address of the node.
    Node(NodeFormEvent),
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
        | Stage::ExistingAccount(_)
        | Stage::Node(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(state: &Finishing, session: &Session, event: FinishingEvent) -> Step {
    match state {
        Finishing::Creating => {
            let FinishingEvent::ProfileCreated(result) = event else {
                return Err(while_working(&event));
            };
            Ok(on_created(result, session))
        }
        Finishing::Publishing => {
            let FinishingEvent::Published(result) = event else {
                return Err(while_working(&event));
            };
            Ok(on_published(result, session))
        }
        Finishing::Opening => {
            let FinishingEvent::SessionOpened(result) = event else {
                return Err(while_working(&event));
            };
            Ok(on_opened(result, session))
        }
        Finishing::SendingAgain { node } => {
            let FinishingEvent::SentAgain(result) = event else {
                return Err(while_working(&event));
            };
            Ok(on_sent_again(result, node, session))
        }
        Finishing::OpeningSent => {
            let FinishingEvent::SessionOpened(result) = event else {
                return Err(while_working(&event));
            };
            Ok(on_sent_opened(result, session))
        }
        Finishing::CreateFailed { fault, dialog } => {
            on_create_failed(*fault, *dialog, session, &event)
        }
        Finishing::NodeFault { fault, form } => on_node_fault(*fault, form, session, event),
        Finishing::NotConfirmed { fault, node, form } => match form {
            Some(form) => on_other_address(*fault, node, form, session, event),
            None => on_not_confirmed(*fault, node, session, &event),
        },
        Finishing::Unsendable { .. } => Err(closes_only(&event)),
        Finishing::NeverSigned => on_never_signed(session, &event),
        Finishing::AskingToRemove { waiting } => on_asking_to_remove(*waiting, session, &event),
        Finishing::Removing => {
            let FinishingEvent::Removed(result) = event else {
                return Err(while_working(&event));
            };
            Ok(on_removed(result, session))
        }
        Finishing::NotAllRemoved(left) => on_not_all_removed(*left, session, &event),
        Finishing::OpenFailed(_) => on_open_failed(session, &event),
    }
}

/// Why a state that waits for the backend refuses `event`: a press waits, an
/// answer nobody asked for is refused.
const fn while_working(event: &FinishingEvent) -> Refusal {
    match event {
        FinishingEvent::NewSeedPressed
        | FinishingEvent::RetryPressed
        | FinishingEvent::LowerTierAsked
        | FinishingEvent::LowerTierConfirmed
        | FinishingEvent::LowerTierCancelled
        | FinishingEvent::BackToStartPressed
        | FinishingEvent::ClosePressed
        | FinishingEvent::SendAgainPressed
        | FinishingEvent::OtherAddressPressed
        | FinishingEvent::AddressBackPressed
        | FinishingEvent::NewAccountPressed
        | FinishingEvent::KeepPressed
        | FinishingEvent::RemovePressed
        | FinishingEvent::QuestionStood
        | FinishingEvent::ContinuePressed => Refusal::Busy,
        FinishingEvent::Node(node) if node.is_a_press() => Refusal::Busy,
        FinishingEvent::Node(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SentAgain(_)
        | FinishingEvent::Removed(_)
        | FinishingEvent::SessionOpened(_) => Refusal::Unexpected,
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
                form: NodeForm::empty(),
            },
            session,
        ),
    }
}

fn on_published(result: Result<(), PublishFailure>, session: &Session) -> Next {
    let Err(PublishFailure { fault, left }) = result else {
        return finishing(Finishing::Opening, session).then(Effect::OpenSession);
    };
    match left {
        AfterPublish::CanPublish => finishing(
            Finishing::NodeFault {
                fault,
                form: session.node().map_or_else(NodeForm::empty, |node| {
                    NodeForm::typing(NodeEntry::from(node))
                }),
            },
            session,
        ),
        AfterPublish::Unfinished(found) => unfinished(found, Some(fault), session),
        AfterPublish::Confirmed => {
            finishing(Finishing::OpeningSent, session).then(Effect::OpenSession)
        }
        // Nobody knows what the folder holds: the unlock gate reads it again.
        // The setup is over: the backend kept nothing of it.
        AfterPublish::NotRead(fault) => to_the_gate(after_fault(fault), session),
    }
}

/// To the screen of an account that is not finished, found by an unlock or
/// left by a publication that failed with `fault`.
pub(super) fn unfinished(
    found: Unfinished,
    fault: Option<PublishFault>,
    session: &Session,
) -> Next {
    match found {
        Unfinished::NotConfirmed { node } => finishing(
            Finishing::NotConfirmed {
                fault,
                node,
                form: None,
            },
            session,
        ),
        Unfinished::NeverSigned => finishing(Finishing::NeverSigned, session),
    }
}

/// To the unlock gate in the state `state`. Nothing of the setup is kept but
/// the level of protection.
fn to_the_gate(state: UnlockState, session: &Session) -> Next {
    Next::to(
        Stage::Unlock(Unlock::fresh(session.tier()).at(state)),
        &Session::new(),
    )
}

/// To the unlock gate with its password form and no reason, as after a start:
/// the backend holds no password any more.
pub(super) fn to_the_password(session: &Session) -> Next {
    to_the_gate(UnlockState::Form { problem: None }, session)
}

/// The records go to the node at `node` again. Only a press leads here.
fn sending_again(node: &NodeAddress, session: &Session) -> Next {
    finishing(Finishing::SendingAgain { node: node.clone() }, session)
        .then(Effect::SendAgain(node.clone()))
}

fn on_sent_again(
    result: Result<Tier, SendAgainFault>,
    node: &NodeAddress,
    session: &Session,
) -> Next {
    match result {
        Ok(tier) => {
            // From here the flow shows the level the account names, not the
            // one read before the password.
            let mut session = session.clone();
            session.tier = Some(tier);
            session.node = Some(node.clone());
            finishing(Finishing::OpeningSent, &session).then(Effect::OpenSession)
        }
        Err(SendAgainFault::NotConfirmed(fault)) => finishing(
            Finishing::NotConfirmed {
                fault: Some(fault),
                node: node.clone(),
                form: None,
            },
            session,
        ),
        Err(SendAgainFault::Unsendable(why)) => finishing(
            Finishing::Unsendable {
                why,
                node: node.clone(),
            },
            session,
        ),
        Err(SendAgainFault::NeverSigned) => finishing(Finishing::NeverSigned, session),
        Err(SendAgainFault::Closed) => to_the_password(session),
    }
}

/// The account the node confirmed was opened, or was not: then the backend
/// holds neither the account nor a password, so the unlock gate asks for it
/// and says why.
fn on_sent_opened(result: Result<AccountNumber, SessionFault>, session: &Session) -> Next {
    match result {
        Ok(number) => on_opened(Ok(number), session),
        // The disk says that the account is not finished, so nothing says that
        // the node confirmed it.
        Err(SessionFault::PasswordGone) => on_opened(Err(SessionFault::PasswordGone), session),
        Err(SessionFault::KeyStoreTemporary | SessionFault::Unclassified) => {
            to_the_gate(UnlockState::FormAfterSend, session)
        }
    }
}

fn on_not_confirmed(
    fault: Option<PublishFault>,
    node: &NodeAddress,
    session: &Session,
    event: &FinishingEvent,
) -> Step {
    match event {
        FinishingEvent::SendAgainPressed => Ok(sending_again(node, session)),
        FinishingEvent::OtherAddressPressed => Ok(finishing(
            Finishing::NotConfirmed {
                fault,
                node: node.clone(),
                form: Some(NodeForm::typing(NodeEntry::from(node))),
            },
            session,
        )),
        // Not built yet: close the app from this screen.
        FinishingEvent::ClosePressed => Err(Refusal::NotBuilt(strings::finishing::CLOSE_APP)),
        FinishingEvent::NewSeedPressed
        | FinishingEvent::RetryPressed
        | FinishingEvent::LowerTierAsked
        | FinishingEvent::LowerTierConfirmed
        | FinishingEvent::LowerTierCancelled
        | FinishingEvent::BackToStartPressed
        | FinishingEvent::AddressBackPressed
        | FinishingEvent::NewAccountPressed
        | FinishingEvent::KeepPressed
        | FinishingEvent::RemovePressed
        | FinishingEvent::QuestionStood
        | FinishingEvent::ContinuePressed
        | FinishingEvent::Node(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SentAgain(_)
        | FinishingEvent::Removed(_)
        | FinishingEvent::SessionOpened(_) => Err(Refusal::Unexpected),
    }
}

/// The form for another address of the node `node`. The records are signed for
/// that node, so one that proves another id is refused here, before anything
/// is saved.
fn on_other_address(
    fault: Option<PublishFault>,
    node: &NodeAddress,
    form: &NodeForm,
    session: &Session,
    event: FinishingEvent,
) -> Step {
    let shown = |form| {
        finishing(
            Finishing::NotConfirmed {
                fault,
                node: node.clone(),
                form,
            },
            session,
        )
    };
    if event == FinishingEvent::AddressBackPressed {
        return match form.phase {
            NodePhase::Checking | NodePhase::Saving(_) => Err(Refusal::Busy),
            NodePhase::Typing { .. } | NodePhase::Reached(_) => Ok(shown(None)),
        };
    }
    let FinishingEvent::Node(event) = event else {
        return Err(Refusal::Unexpected);
    };
    let (form, work) = form.on(only_the_same_node(event, node))?;
    let stay = shown(Some(form));
    Ok(match work {
        FormWork::Nothing => stay,
        FormWork::Check(entry) => stay.then(Effect::CheckNode(NodeSite::Retry, entry)),
        FormWork::Save(node) => stay.then(Effect::SaveNode(NodeSite::Retry, node)),
        FormWork::Accepted(reached) => sending_again(reached.address(), session),
    })
}

/// `event`, where a node that proved another id than the one of `node` is a
/// refusal of the form.
fn only_the_same_node(event: NodeFormEvent, node: &NodeAddress) -> NodeFormEvent {
    match event {
        NodeFormEvent::Reached(Ok(reached)) if !node.is_of(reached.id()) => {
            NodeFormEvent::Reached(Err(NodeRefusal::IdChanged))
        }
        NodeFormEvent::Reached(_)
        | NodeFormEvent::Submitted(_)
        | NodeFormEvent::UsePressed
        | NodeFormEvent::Saved(_) => event,
    }
}

fn on_opened(result: Result<AccountNumber, SessionFault>, session: &Session) -> Next {
    match result {
        Ok(number) => {
            let mut session = session.clone();
            session.account_number = Some(number);
            Next::to(Stage::Names(Names::editing()), &session)
        }
        // The next unlock says what the account is.
        Err(SessionFault::PasswordGone) => to_the_password(session),
        Err(fault @ (SessionFault::KeyStoreTemporary | SessionFault::Unclassified)) => {
            finishing(Finishing::OpenFailed(fault), session)
        }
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
        | FinishingEvent::SendAgainPressed
        | FinishingEvent::OtherAddressPressed
        | FinishingEvent::AddressBackPressed
        | FinishingEvent::NewAccountPressed
        | FinishingEvent::KeepPressed
        | FinishingEvent::RemovePressed
        | FinishingEvent::QuestionStood
        | FinishingEvent::ContinuePressed
        | FinishingEvent::RetryPressed
        | FinishingEvent::Node(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SentAgain(_)
        | FinishingEvent::Removed(_)
        | FinishingEvent::SessionOpened(_) => Err(Refusal::Unexpected),
    }
}

fn on_node_fault(
    fault: PublishFault,
    form: &NodeForm,
    session: &Session,
    event: FinishingEvent,
) -> Step {
    let FinishingEvent::Node(event) = event else {
        return Err(Refusal::Unexpected);
    };
    let (form, work) = form.on(event)?;
    let stay = finishing(Finishing::NodeFault { fault, form }, session);
    Ok(match work {
        FormWork::Nothing => stay,
        FormWork::Check(entry) => stay.then(Effect::CheckNode(NodeSite::Retry, entry)),
        FormWork::Save(node) => stay.then(Effect::SaveNode(NodeSite::Retry, node)),
        // The account is published on the node the person was shown.
        FormWork::Accepted(node) => {
            let mut session = session.clone();
            session.node = Some(node.address().clone());
            publishing(&session)
        }
    })
}

/// The account that was never signed: the question comes before any removal.
fn on_never_signed(session: &Session, event: &FinishingEvent) -> Step {
    if *event == FinishingEvent::NewAccountPressed {
        Ok(finishing(
            Finishing::AskingToRemove { waiting: true },
            session,
        ))
    } else {
        Err(closes_only(event))
    }
}

/// The question: only its confirmed answer removes, every other one keeps.
fn on_asking_to_remove(waiting: bool, session: &Session, event: &FinishingEvent) -> Step {
    if *event == FinishingEvent::KeepPressed {
        Ok(finishing(Finishing::NeverSigned, session))
    } else if *event == FinishingEvent::QuestionStood && waiting {
        Ok(finishing(
            Finishing::AskingToRemove { waiting: false },
            session,
        ))
    } else if *event == FinishingEvent::RemovePressed && !waiting {
        Ok(finishing(Finishing::Removing, session).then(Effect::RemoveUnfinished))
    } else {
        Err(Refusal::Unexpected)
    }
}

fn on_removed(result: Result<(), Leftover>, session: &Session) -> Next {
    match result {
        Ok(()) => to_a_new_account(session),
        Err(left) => finishing(Finishing::NotAllRemoved(left), session),
    }
}

/// To the first step of a new account in the same folder. The node of the
/// attempt stays in its field. Nothing is said about earlier notes: the seed of
/// the attempt can belong to an account that exists.
fn to_a_new_account(session: &Session) -> Next {
    let session = session.after_stop(SeedHistory::First);
    Next::to(Stage::Node(NodeStep::for_session(&session)), &session)
}

/// Where "Continue" leads after a removal that left something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WayOn {
    /// To the password: the account is still there.
    Unlock,
    /// To a new account in the same folder.
    NewAccount,
    /// Nowhere: nothing can be done in this folder now.
    Nowhere,
}

/// Where "Continue" leads after a removal that left `left`.
#[must_use]
pub const fn way_on(left: Leftover) -> WayOn {
    match left {
        Leftover::Account => WayOn::Unlock,
        Leftover::KeyStoreEntry | Leftover::KeyStoreNote => WayOn::NewAccount,
        Leftover::KeyFile | Leftover::DamagedKeyStoreNote | Leftover::NotRead => WayOn::Nowhere,
    }
}

fn on_not_all_removed(left: Leftover, session: &Session, event: &FinishingEvent) -> Step {
    match way_on(left) {
        WayOn::Nowhere => Err(closes_only(event)),
        WayOn::Unlock | WayOn::NewAccount if *event != FinishingEvent::ContinuePressed => {
            Err(Refusal::Unexpected)
        }
        WayOn::Unlock => Ok(to_the_gate(UnlockState::Form { problem: None }, session)),
        WayOn::NewAccount => Ok(to_a_new_account(session)),
    }
}

/// Why a screen refuses `event` whose one control, or the only other one, is
/// "Close Pigeon Swarm", which is not built yet.
const fn closes_only(event: &FinishingEvent) -> Refusal {
    match event {
        // Not built yet: close the app from this screen.
        FinishingEvent::ClosePressed => Refusal::NotBuilt(strings::finishing::CLOSE_APP),
        FinishingEvent::NewSeedPressed
        | FinishingEvent::RetryPressed
        | FinishingEvent::LowerTierAsked
        | FinishingEvent::LowerTierConfirmed
        | FinishingEvent::LowerTierCancelled
        | FinishingEvent::BackToStartPressed
        | FinishingEvent::SendAgainPressed
        | FinishingEvent::OtherAddressPressed
        | FinishingEvent::AddressBackPressed
        | FinishingEvent::NewAccountPressed
        | FinishingEvent::KeepPressed
        | FinishingEvent::RemovePressed
        | FinishingEvent::QuestionStood
        | FinishingEvent::ContinuePressed
        | FinishingEvent::Node(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SentAgain(_)
        | FinishingEvent::Removed(_)
        | FinishingEvent::SessionOpened(_) => Refusal::Unexpected,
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
        | FinishingEvent::SendAgainPressed
        | FinishingEvent::OtherAddressPressed
        | FinishingEvent::AddressBackPressed
        | FinishingEvent::NewAccountPressed
        | FinishingEvent::KeepPressed
        | FinishingEvent::RemovePressed
        | FinishingEvent::QuestionStood
        | FinishingEvent::ContinuePressed
        | FinishingEvent::Node(_)
        | FinishingEvent::ProfileCreated(_)
        | FinishingEvent::Published(_)
        | FinishingEvent::SentAgain(_)
        | FinishingEvent::Removed(_)
        | FinishingEvent::SessionOpened(_) => Err(Refusal::Unexpected),
    }
}
