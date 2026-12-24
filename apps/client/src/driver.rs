// SPDX-License-Identifier: AGPL-3.0-only
//! The driver of the first-run flow: it performs an effect of the model with
//! one call of the backend, turns the answer into the outcome event, and hands
//! that event back to the model.
//!
//! The model decides and does no I/O; the backend works and decides nothing;
//! the driver is the only code between them. It is plain Rust: the window runs
//! [`run`] as a task of its UI runtime and a test runs it on a double.
//!
//! A secret travels beside the effect, in [`Carried`], never inside it. The
//! one effect that needs it takes it out and moves it into the call of the
//! backend. An effect that does not find the secret it needs calls nothing.
//!
//! Four entries:
//!
//! - [`reveal`] performs [`Effect::RevealSeed`]. It is apart because the
//!   screen builds its seed node inside the call, on the thread of the UI.
//! - [`copy_node_id`] performs [`Effect::CopyNodeId`]. It is apart because it
//!   asks the pasteboard and not the account backend.
//! - [`run_sync`] performs the effects that answer at once (the check of the
//!   typed group, the drop of a seed) inside the handler of the event, so a
//!   typed group is checked before the handler returns.
//! - [`run`] performs every other effect and goes on, effect after effect,
//!   until the model has nothing more to do.

use std::rc::Rc;
use std::task::Poll;

use crate::model::first_run::{
    CheckEvent, Effect, Event, ExistingEvent, FinishingEvent, FolderEvent, NamesEvent,
    NodeCopyEvent, NodeEvent, NodeFormEvent, NodeSite, NoticesEvent, Outcome, ProtectEvent,
    ReadyEvent, RestoreEvent, SeedGateEvent, UnlockEvent, WelcomeEvent,
};
use crate::model::shell::Op;
use crate::port::first_run::{
    FirstRunBackend, LowerTierChoice, NodeId, ReachedNode, RestoreNodeFault, SeedSheet,
    UnlockAnswer, UnlockFault, UnlockPolicy,
};
use crate::port::public_copy::{self, PublicPasteboard};
use crate::secret::SecretText;

/// The secret that travels with an effect.
pub enum Carried {
    /// No secret.
    Nothing,
    /// The password of the protect step, for [`Effect::SetPassword`], of the
    /// unlock, for [`Effect::Unlock`], or of the question before a restore is
    /// given up, for [`Effect::GiveUp`].
    Password(SecretText),
    /// The typed seed group, for [`Effect::ConfirmGroup`].
    Answer(SecretText),
    /// The typed recovery seed, for [`Effect::ReadSeed`].
    Seed(SecretText),
}

impl Carried {
    /// Takes the secret out and leaves [`Carried::Nothing`].
    fn take(&mut self) -> Self {
        std::mem::replace(self, Self::Nothing)
    }
}

/// Performs [`Effect::RevealSeed`]: the backend makes a new seed and calls
/// `show` once with its sheet. The answer is the event for the model.
///
/// Call it from the handler of "Show my seed" only, after the model answered
/// that press with the effect. A render never calls it.
#[must_use]
pub fn reveal(backend: &dyn FirstRunBackend, show: &mut dyn FnMut(SeedSheet<'_>)) -> Event {
    Event::SeedGate(SeedGateEvent::Revealed(backend.reveal_seed(show)))
}

/// Performs [`Effect::CopyNodeId`] with [`public_copy::copy_node_id`] and hands
/// the answer to `apply` with the number `op`.
///
/// The model refuses an answer that comes late, and nothing follows one it
/// takes: no step of the first run waits for a copy.
pub fn copy_node_id<Apply>(
    pasteboard: &dyn PublicPasteboard,
    op: Op,
    id: NodeId,
    mut apply: Apply,
) -> impl Future<Output = ()> + use<Apply>
where
    Apply: FnMut(Event) -> Outcome,
{
    public_copy::copy_node_id(pasteboard, id, async move |answer| {
        let _ = apply(Event::NodeCopy(NodeCopyEvent::Answered { op, answer }));
    })
}

/// The event of the node form at `site` for `event`.
fn node_event(site: NodeSite, event: NodeFormEvent) -> Event {
    match site {
        NodeSite::Step => Event::Node(NodeEvent::Form(event)),
        NodeSite::Retry => Event::Finishing(FinishingEvent::Node(event)),
    }
}

/// What a step of the driver leaves to do.
enum Rest {
    /// The effect was performed; this is its outcome event.
    Event(Event),
    /// The effect is not one this entry performs: it is handed back.
    NotMine(Effect, Carried),
    /// Nothing is left: the effect had no event, or it lacked its secret.
    Done,
}

/// Performs `effect` when it is one that answers at once.
fn perform_sync(backend: &dyn FirstRunBackend, effect: Effect, mut carried: Carried) -> Rest {
    match effect {
        Effect::ConfirmGroup => match carried.take() {
            Carried::Answer(answer) => Rest::Event(Event::Check(CheckEvent::Checked(
                backend.confirm_group(answer),
            ))),
            Carried::Nothing | Carried::Password(_) | Carried::Seed(_) => Rest::Done,
        },
        Effect::DiscardSeed => {
            backend.discard_seed();
            Rest::Done
        }
        Effect::None => Rest::Done,
        Effect::CheckStart
        | Effect::CheckFolder
        | Effect::CheckNode(..)
        | Effect::SaveNode(..)
        | Effect::SaveNodeOfARestore(_)
        | Effect::AskAccount(_)
        | Effect::ReadOffer
        | Effect::SetPassword(_)
        | Effect::RevealSeed
        | Effect::CancelSetup
        | Effect::CreateProfile(_)
        | Effect::Publish(_)
        | Effect::SendAgain(_)
        | Effect::RemoveUnfinished
        | Effect::DeleteRemains
        | Effect::CloseApp
        | Effect::OpenSession
        | Effect::PublishDisplayName(_)
        | Effect::PublishUsername(..)
        | Effect::OpenApp
        | Effect::Unlock(_)
        | Effect::OpenUnlocked(_)
        | Effect::ReadStateAgain
        | Effect::OpenToRead
        | Effect::CloseUnlocked
        | Effect::ReadSeed
        | Effect::FindAccount(..)
        | Effect::Restore
        | Effect::AskToGiveUp(_)
        | Effect::GiveUp
        | Effect::OpenRestored
        | Effect::DiscardRestoreSeed
        | Effect::CopyNodeId { .. }
        | Effect::ReadChanges
        | Effect::AnswerChange(..) => Rest::NotMine(effect, carried),
    }
}

/// Performs `first` and what follows it, as long as each effect answers at
/// once. Returns the first effect that does not, with the secret that is
/// left, for [`run`]; or [`Effect::None`] when nothing is left.
///
/// A refused event ends the chain: nothing more is performed.
pub fn run_sync(
    apply: &mut dyn FnMut(Event) -> Outcome,
    backend: &dyn FirstRunBackend,
    first: Effect,
    carried: Carried,
) -> (Effect, Carried) {
    let mut effect = first;
    let mut carried = carried;
    loop {
        match perform_sync(backend, effect, carried) {
            Rest::Event(event) => match apply(event) {
                Outcome::Moved(next) => {
                    effect = next;
                    carried = Carried::Nothing;
                }
                Outcome::Refused(_) => return (Effect::None, Carried::Nothing),
            },
            Rest::NotMine(effect, carried) => return (effect, carried),
            Rest::Done => return (Effect::None, Carried::Nothing),
        }
    }
}

/// Hands the new password to the backend. Without one nothing is asked.
async fn set_password(
    backend: &dyn FirstRunBackend,
    carried: Carried,
    choice: LowerTierChoice,
) -> Rest {
    match carried {
        Carried::Password(password) => Rest::Event(Event::Protect(ProtectEvent::PasswordSet(
            backend.set_password(password, choice).await,
        ))),
        Carried::Nothing | Carried::Answer(_) | Carried::Seed(_) => Rest::Done,
    }
}

/// Unlocks with the password. Without one nothing is asked.
async fn unlock(
    backend: &dyn FirstRunBackend,
    carried: Carried,
    policy: UnlockPolicy,
    apply: &mut dyn FnMut(Event) -> Outcome,
) -> Rest {
    match carried {
        Carried::Password(password) => {
            let answer = unlock_telling_the_raise(backend, password, policy, apply).await;
            Rest::Event(Event::Unlock(unlock_event(answer)))
        }
        Carried::Nothing | Carried::Answer(_) | Carried::Seed(_) => Rest::Done,
    }
}

/// Hands the typed seed of a restore to the backend. Without one nothing is
/// asked.
async fn read_seed(backend: &dyn FirstRunBackend, carried: Carried) -> Rest {
    match carried {
        Carried::Seed(typed) => Rest::Event(Event::Restore(RestoreEvent::SeedRead(
            backend.read_seed(typed).await,
        ))),
        Carried::Nothing | Carried::Password(_) | Carried::Answer(_) => Rest::Done,
    }
}

/// Gives up the restore in the folder with the typed password. Without one
/// nothing is asked.
async fn give_up(backend: &dyn FirstRunBackend, carried: Carried) -> Rest {
    match carried {
        Carried::Password(password) => Rest::Event(Event::Restore(RestoreEvent::GaveUp(
            backend.give_up(password).await,
        ))),
        Carried::Nothing | Carried::Answer(_) | Carried::Seed(_) => Rest::Done,
    }
}

/// Saves the node of a restore. A folder that takes no restore any more is no
/// refusal of the node.
async fn save_node_of_a_restore(backend: &dyn FirstRunBackend, node: ReachedNode) -> Rest {
    let saved = match backend.save_node_of_a_restore(&node).await {
        Ok(()) => Ok(()),
        Err(RestoreNodeFault::Node(refusal)) => Err(refusal),
        Err(RestoreNodeFault::Folder(start)) => {
            return Rest::Event(Event::Node(NodeEvent::FolderTaken(start)));
        }
    };
    Rest::Event(node_event(NodeSite::Step, NodeFormEvent::Saved(saved)))
}

/// Performs `effect` when it is one of the restore from a recovery seed.
async fn perform_on_restore(
    backend: &dyn FirstRunBackend,
    effect: Effect,
    mut carried: Carried,
) -> Rest {
    match effect {
        Effect::ReadSeed => read_seed(backend, carried.take()).await,
        Effect::FindAccount(node, choice) => Rest::Event(Event::Restore(RestoreEvent::Looked(
            backend.find_account(&node, choice).await,
        ))),
        Effect::Restore => {
            Rest::Event(Event::Restore(RestoreEvent::Ended(backend.restore().await)))
        }
        Effect::AskToGiveUp(cause) => Rest::Event(Event::Restore(RestoreEvent::Ended(
            backend.ask_to_give_up(cause).await,
        ))),
        Effect::GiveUp => give_up(backend, carried.take()).await,
        Effect::OpenRestored => Rest::Event(Event::Restore(RestoreEvent::SessionOpened(
            backend.open_session().await,
        ))),
        Effect::DiscardRestoreSeed => {
            backend.discard_restore_seed().await;
            Rest::Done
        }
        Effect::CheckStart
        | Effect::CheckFolder
        | Effect::CheckNode(..)
        | Effect::SaveNode(..)
        | Effect::SaveNodeOfARestore(_)
        | Effect::AskAccount(_)
        | Effect::ReadOffer
        | Effect::SetPassword(_)
        | Effect::RevealSeed
        | Effect::CancelSetup
        | Effect::ConfirmGroup
        | Effect::DiscardSeed
        | Effect::CreateProfile(_)
        | Effect::Publish(_)
        | Effect::SendAgain(_)
        | Effect::RemoveUnfinished
        | Effect::DeleteRemains
        | Effect::CloseApp
        | Effect::OpenSession
        | Effect::PublishDisplayName(_)
        | Effect::PublishUsername(..)
        | Effect::OpenApp
        | Effect::Unlock(_)
        | Effect::OpenUnlocked(_)
        | Effect::ReadStateAgain
        | Effect::OpenToRead
        | Effect::CloseUnlocked
        | Effect::ReadChanges
        | Effect::AnswerChange(..)
        | Effect::CopyNodeId { .. }
        | Effect::None => Rest::NotMine(effect, carried),
    }
}

/// Performs `effect` when it is one on the finished account of the folder: its
/// unlock, its open, its notices and its close.
///
/// An unlock is the one effect that says something on the way: when the
/// backend begins to improve the protection of the key, `apply` gets that
/// notice before the answer comes, so the screen can say so.
async fn perform_on_account(
    backend: &dyn FirstRunBackend,
    effect: Effect,
    mut carried: Carried,
    apply: &mut dyn FnMut(Event) -> Outcome,
) -> Rest {
    match effect {
        Effect::OpenApp => Rest::Event(Event::Ready(ReadyEvent::AppOpened(
            backend.open_app().await,
        ))),
        Effect::Unlock(policy) => unlock(backend, carried.take(), policy, apply).await,
        Effect::OpenUnlocked(node) => Rest::Event(Event::Unlock(UnlockEvent::AppOpened(
            backend.open_unlocked(&node).await,
        ))),
        Effect::ReadStateAgain => Rest::Event(Event::Unlock(unlock_event(
            backend.read_state_again().await,
        ))),
        Effect::OpenToRead => Rest::Event(Event::Unlock(UnlockEvent::AppOpened(
            backend.open_to_read().await,
        ))),
        Effect::CloseUnlocked => {
            backend.close_unlocked().await;
            Rest::Done
        }
        Effect::ReadChanges => Rest::Event(Event::Notices(NoticesEvent::Listed(
            backend.own_changes().await,
        ))),
        Effect::AnswerChange(change, answer) => {
            let result = backend.answer_change(change, answer).await;
            Rest::Event(Event::Notices(NoticesEvent::Answered { change, result }))
        }
        Effect::CheckStart
        | Effect::CheckFolder
        | Effect::CheckNode(..)
        | Effect::SaveNode(..)
        | Effect::SaveNodeOfARestore(_)
        | Effect::AskAccount(_)
        | Effect::ReadOffer
        | Effect::SetPassword(_)
        | Effect::RevealSeed
        | Effect::CancelSetup
        | Effect::ConfirmGroup
        | Effect::DiscardSeed
        | Effect::CreateProfile(_)
        | Effect::Publish(_)
        | Effect::SendAgain(_)
        | Effect::RemoveUnfinished
        | Effect::DeleteRemains
        | Effect::CloseApp
        | Effect::OpenSession
        | Effect::PublishDisplayName(_)
        | Effect::PublishUsername(..)
        | Effect::ReadSeed
        | Effect::FindAccount(..)
        | Effect::Restore
        | Effect::AskToGiveUp(_)
        | Effect::GiveUp
        | Effect::OpenRestored
        | Effect::DiscardRestoreSeed
        | Effect::CopyNodeId { .. }
        | Effect::None => Rest::NotMine(effect, carried),
    }
}

/// Performs `effect` when it is one that takes time.
async fn perform(
    backend: &dyn FirstRunBackend,
    effect: Effect,
    mut carried: Carried,
    apply: &mut dyn FnMut(Event) -> Outcome,
) -> Rest {
    match effect {
        Effect::CheckStart => Rest::Event(Event::Welcome(WelcomeEvent::StartChecked(
            backend.profile_start().await,
        ))),
        Effect::CheckFolder => Rest::Event(Event::Existing(ExistingEvent::FolderChecked(
            backend.profile_start().await,
        ))),
        Effect::CheckNode(site, entry) => Rest::Event(node_event(
            site,
            NodeFormEvent::Reached(backend.reach_node(&entry, None).await),
        )),
        Effect::SaveNode(site, node) => Rest::Event(node_event(
            site,
            NodeFormEvent::Saved(backend.save_node(&node).await),
        )),
        Effect::SaveNodeOfARestore(node) => save_node_of_a_restore(backend, node).await,
        Effect::AskAccount(node) => Rest::Event(Event::Node(NodeEvent::AccountAsked(
            backend.account_at(&node).await,
        ))),
        Effect::ReadOffer => Rest::Event(Event::Protect(ProtectEvent::OfferRead(
            backend.protection_offer().await,
        ))),
        Effect::SetPassword(choice) => set_password(backend, carried.take(), choice).await,
        Effect::CancelSetup => {
            backend.cancel().await;
            Rest::Done
        }
        Effect::CreateProfile(choice) => Rest::Event(Event::Finishing(
            FinishingEvent::ProfileCreated(backend.create_profile(choice).await),
        )),
        Effect::Publish(node) => Rest::Event(Event::Finishing(FinishingEvent::Published(
            backend.publish(&node).await,
        ))),
        Effect::SendAgain(node) => Rest::Event(Event::Finishing(FinishingEvent::SentAgain(
            backend.send_again(&node).await,
        ))),
        Effect::RemoveUnfinished => Rest::Event(Event::Finishing(FinishingEvent::Removed(
            backend.remove_unfinished().await,
        ))),
        Effect::DeleteRemains => Rest::Event(Event::Welcome(WelcomeEvent::Folder(
            FolderEvent::Deleted(backend.delete_remains().await),
        ))),
        Effect::OpenSession => Rest::Event(Event::Finishing(FinishingEvent::SessionOpened(
            backend.open_session().await,
        ))),
        Effect::PublishDisplayName(name) => Rest::Event(Event::Names(
            NamesEvent::DisplayNamePublished(backend.publish_display_name(&name).await),
        )),
        Effect::PublishUsername(name, findable) => Rest::Event(Event::Names(
            NamesEvent::UsernamePublished(backend.publish_username(&name, findable).await),
        )),
        Effect::OpenApp
        | Effect::Unlock(_)
        | Effect::OpenUnlocked(_)
        | Effect::ReadStateAgain
        | Effect::OpenToRead
        | Effect::CloseUnlocked
        | Effect::ReadChanges
        | Effect::AnswerChange(..) => perform_on_account(backend, effect, carried, apply).await,
        Effect::ReadSeed
        | Effect::FindAccount(..)
        | Effect::Restore
        | Effect::AskToGiveUp(_)
        | Effect::GiveUp
        | Effect::OpenRestored
        | Effect::DiscardRestoreSeed => perform_on_restore(backend, effect, carried).await,
        // A seed is revealed only by `reveal`, from the handler that holds
        // the place its node goes to, and an ID is copied only by
        // `copy_node_id`, from the press of its button. The window closes at the
        // root of the flow, which holds the way to it.
        Effect::RevealSeed | Effect::CopyNodeId { .. } | Effect::CloseApp | Effect::None => {
            Rest::Done
        }
        Effect::ConfirmGroup | Effect::DiscardSeed => Rest::NotMine(effect, carried),
    }
}

/// The event of the answer of an unlock: an account that is not finished, one
/// whose device was removed, one with something that cannot be read and a
/// restore that stopped have events of their own, so nothing takes them for an
/// open one.
fn unlock_event(answer: Result<UnlockAnswer, UnlockFault>) -> UnlockEvent {
    match answer {
        Ok(UnlockAnswer::Opened(unlocked)) => UnlockEvent::Answered(Ok(unlocked)),
        Ok(UnlockAnswer::Removed { account, changes }) => {
            UnlockEvent::FoundRemoved(account, changes)
        }
        Ok(UnlockAnswer::NotRead(found, unread)) => UnlockEvent::NotRead(found, unread),
        Ok(UnlockAnswer::Unfinished { found, tier }) => UnlockEvent::FoundUnfinished(found, tier),
        Ok(UnlockAnswer::RestoreStopped { listed }) => UnlockEvent::FoundStoppedRestore(listed),
        Err(fault) => UnlockEvent::Answered(Err(fault)),
    }
}

/// The unlock, with the notice of the raise handed to `apply` when it comes
/// before the answer. An answer that is ready wins over a notice that is ready
/// at the same time.
async fn unlock_telling_the_raise(
    backend: &dyn FirstRunBackend,
    password: SecretText,
    policy: UnlockPolicy,
    apply: &mut dyn FnMut(Event) -> Outcome,
) -> Result<UnlockAnswer, UnlockFault> {
    let mut unlock = backend.unlock(password, policy);
    let mut raise = backend.raise_started();
    let raised = std::future::poll_fn(|context| {
        if let Poll::Ready(answer) = unlock.as_mut().poll(context) {
            return Poll::Ready(Err(answer));
        }
        raise.as_mut().poll(context).map(Ok)
    })
    .await;
    if let Err(answer) = raised {
        return answer;
    }
    // The notice cannot change the answer: a refused one is dropped.
    let _ = apply(Event::Unlock(UnlockEvent::RaiseStarted));
    unlock.await
}

/// Performs `first` and every effect that follows, until the model has
/// nothing more to do or refuses an event.
///
/// A whole chain is one call: a matched group leads to the creation, the
/// publication and the open without a second entry. In the window the task
/// belongs to the root of the flow, so it goes on when the screen that started
/// it is gone.
pub async fn run(
    mut apply: impl FnMut(Event) -> Outcome,
    backend: Rc<dyn FirstRunBackend>,
    first: Effect,
    carried: Carried,
) {
    let (mut effect, mut carried) = run_sync(&mut apply, backend.as_ref(), first, carried);
    loop {
        let event = match perform(backend.as_ref(), effect, carried, &mut apply).await {
            Rest::Event(event) => event,
            Rest::NotMine(..) | Rest::Done => return,
        };
        let Outcome::Moved(next) = apply(event) else {
            return;
        };
        (effect, carried) = run_sync(&mut apply, backend.as_ref(), next, Carried::Nothing);
    }
}

#[cfg(test)]
mod tests;
