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
//! Three entries:
//!
//! - [`reveal`] performs [`Effect::RevealSeed`]. It is apart because the
//!   screen builds its seed node inside the call, on the thread of the UI.
//! - [`run_sync`] performs the effects that answer at once (the address check,
//!   the check of the typed group, the drop of a seed) inside the handler of
//!   the event, so a typed group is checked before the handler returns.
//! - [`run`] performs every other effect and goes on, effect after effect,
//!   until the model has nothing more to do.

use std::rc::Rc;

use crate::model::first_run::{
    CheckEvent, Effect, Event, FinishingEvent, NamesEvent, NodeEvent, Outcome, ProtectEvent,
    ReadyEvent, SeedGateEvent, UnlockEvent, WelcomeEvent,
};
use crate::port::first_run::{FirstRunBackend, SeedSheet};
use crate::secret::SecretText;

/// The secret that travels with an effect.
pub enum Carried {
    /// No secret.
    Nothing,
    /// The password of the protect step, for [`Effect::SetPassword`], or of
    /// the unlock, for [`Effect::Unlock`].
    Password(SecretText),
    /// The typed seed group, for [`Effect::ConfirmGroup`].
    Answer(SecretText),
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
        Effect::CheckNode(entry) => Rest::Event(Event::Node(NodeEvent::Checked(
            backend.check_node_address(entry.text()),
        ))),
        Effect::CheckNodeAgain(entry) => Rest::Event(Event::Finishing(
            FinishingEvent::NodeChecked(backend.check_node_address(entry.text())),
        )),
        Effect::ConfirmGroup => match carried.take() {
            Carried::Answer(answer) => Rest::Event(Event::Check(CheckEvent::Checked(
                backend.confirm_group(answer),
            ))),
            Carried::Nothing | Carried::Password(_) => Rest::Done,
        },
        Effect::DiscardSeed => {
            backend.discard_seed();
            Rest::Done
        }
        Effect::None => Rest::Done,
        Effect::CheckStart
        | Effect::SetPassword(_)
        | Effect::RevealSeed
        | Effect::CancelSetup
        | Effect::CreateProfile(_)
        | Effect::Publish(_)
        | Effect::OpenSession
        | Effect::PublishDisplayName(_)
        | Effect::PublishUsername(..)
        | Effect::OpenApp
        | Effect::Unlock(_)
        | Effect::OpenUnlocked(_)
        | Effect::CloseUnlocked => Rest::NotMine(effect, carried),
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

/// Performs `effect` when it is one that takes time.
async fn perform(backend: &dyn FirstRunBackend, effect: Effect, mut carried: Carried) -> Rest {
    match effect {
        Effect::CheckStart => Rest::Event(Event::Welcome(WelcomeEvent::StartChecked(
            backend.profile_start().await,
        ))),
        Effect::SetPassword(choice) => match carried.take() {
            Carried::Password(password) => Rest::Event(Event::Protect(ProtectEvent::PasswordSet(
                backend.set_password(password, choice).await,
            ))),
            Carried::Nothing | Carried::Answer(_) => Rest::Done,
        },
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
        Effect::OpenSession => Rest::Event(Event::Finishing(FinishingEvent::SessionOpened(
            backend.open_session().await,
        ))),
        Effect::PublishDisplayName(name) => Rest::Event(Event::Names(
            NamesEvent::DisplayNamePublished(backend.publish_display_name(&name).await),
        )),
        Effect::PublishUsername(name, findable) => Rest::Event(Event::Names(
            NamesEvent::UsernamePublished(backend.publish_username(&name, findable).await),
        )),
        Effect::OpenApp => Rest::Event(Event::Ready(ReadyEvent::AppOpened(
            backend.open_app().await,
        ))),
        Effect::Unlock(policy) => match carried.take() {
            Carried::Password(password) => Rest::Event(Event::Unlock(UnlockEvent::Answered(
                backend.unlock(password, policy).await,
            ))),
            Carried::Nothing | Carried::Answer(_) => Rest::Done,
        },
        Effect::OpenUnlocked(node) => Rest::Event(Event::Unlock(UnlockEvent::AppOpened(
            backend.open_unlocked(&node).await,
        ))),
        Effect::CloseUnlocked => {
            backend.close_unlocked().await;
            Rest::Done
        }
        // A seed is revealed only by `reveal`, from the handler that holds
        // the place its node goes to.
        Effect::RevealSeed | Effect::None => Rest::Done,
        Effect::CheckNode(_)
        | Effect::CheckNodeAgain(_)
        | Effect::ConfirmGroup
        | Effect::DiscardSeed => Rest::NotMine(effect, carried),
    }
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
        let event = match perform(backend.as_ref(), effect, carried).await {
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
