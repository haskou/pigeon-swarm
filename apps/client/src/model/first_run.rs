// SPDX-License-Identifier: AGPL-3.0-only
//! First run: the state machine of the flow that creates an account, or
//! restores the one of a recovery seed.
//!
//! [`FirstRun`] is the whole state. It changes in one place,
//! [`FirstRun::apply`], which takes an [`Event`] and answers with an
//! [`Outcome`]: the flow moved, and here is the [`Effect`] the driver must
//! perform, or the event was refused and nothing changed. `apply` is
//! deterministic and does no I/O.
//!
//! Two kinds of event exist. A person event (`...Pressed`, `Submitted`) comes
//! from a control. An outcome event comes from the driver, with the typed
//! answer of the backend to an effect.
//!
//! Rules of this module tree:
//!
//! - No wildcard arm. `apply` matches the group of the event; the stage file
//!   of the group lists every other stage by name and every event of its own.
//!   A new stage or event does not compile until every site names it.
//! - No back event exists for the seed gate, the shown seed, the check, the
//!   mismatch, the finishing and the names: a way back to a seed cannot be
//!   written.
//! - The only way into [`Stage::Finishing`] is the answer "the group matched"
//!   on the check stage.
//! - No type here can hold a secret (see the parent module).
//!
//! What this model does not hold: on the four states whose effect answers at
//! once (the node step, the seed gate, the check and the address after a
//! failed publication) an answer is taken without a record that it was asked
//! for. The driver performs such an effect and hands back its answer inside
//! the handler of the press ([`crate::driver::run_sync`]), so no other event
//! comes between the two. That no account is made without a seed the person
//! confirmed is held by the backend, not here: its creation answers
//! [`CreateFault::NotConfirmed`](crate::port::first_run::CreateFault) when no
//! confirmed seed waits (`tests/sdk_backend.rs`,
//! `no_account_is_made_without_a_matched_group`). The states that wait for an
//! answer that takes time refuse every other answer.

use std::mem::discriminant;

use super::node_copy::NodeCopy;
use super::shell::Op;
use crate::port::chat::Findable;
use crate::port::first_run::{
    DisplayName, GiveUpCause, LowerTierChoice, NodeAddress, NodeEntry, NodeId, ReachedNode,
    UnlockPolicy, UsernameText,
};
use crate::port::notices::{OwnAnswer, OwnChangeId};

pub mod check;
pub mod finishing;
pub mod names;
pub mod node;
pub mod node_copy;
pub mod node_list;
pub mod notices;
pub mod protect;
pub mod ready;
pub mod restore;
pub mod seed;
pub mod session;
pub mod strings;
pub mod unlock;
pub mod welcome;

#[cfg(test)]
mod tests;

pub use check::{CheckEvent, CheckNotes, MismatchEvent, MismatchStep};
pub use finishing::{Finishing, FinishingEvent};
pub use names::{Names, NamesEntry, NamesEvent, NamesPhase, NamesProgress};
pub use node::{NodeEvent, NodeFor, NodeForm, NodeFormEvent, NodePhase, NodeSite, NodeStep};
pub use node_copy::NodeCopyEvent;
pub use notices::{Notices, NoticesEvent};
pub use protect::{Protect, ProtectEvent, ProtectForm, ProtectNotice, Reveal, RevealField};
pub use ready::{Ready, ReadyEvent, ReadyFor, ReadyPhase};
pub use restore::give_up::GivingUp;
pub use restore::new_folder::CameFrom;
pub use restore::{Restore, RestoreEvent, SeedForm};
pub use seed::{SeedGate, SeedGateEvent, SeedShown, SeedShownEvent};
pub use session::{Deleted, FormGeneration, LockNote, PasswordDoubt, SeedHistory, Session, Setup};
pub use unlock::{Problem, Unlock, UnlockEvent, UnlockState};
pub use welcome::folder::{FolderEvent, FolderPage};
pub use welcome::{Existing, ExistingEvent, Welcome, WelcomeEvent};

/// The state of the first-run flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstRun {
    /// Where the flow stands.
    stage: Stage,
    /// What the flow keeps across its steps.
    session: Session,
    /// The generation of the forms.
    forms: FormGeneration,
    /// The generation of the Show controls, over a form that stays.
    shows: FormGeneration,
    /// The last press of a Copy button, while its page is on screen.
    copy: Option<NodeCopy>,
    /// The number the next press of a Copy button takes. It never starts
    /// again, so a late answer finds no other press.
    next_copy: u64,
}

/// Where the flow stands. Each stage is one screen, with its sub-states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage {
    /// The welcome.
    Welcome(Welcome),
    /// "I already have an account": the two ways to bring it here.
    ExistingAccount(Existing),
    /// Choose a node.
    Node(NodeStep),
    /// Protect this device: the password.
    Protect(Protect),
    /// The recovery seed, before it is shown.
    SeedGate(SeedGate),
    /// The recovery seed, shown.
    SeedShown(SeedShown),
    /// Check your notes: one group typed back.
    CheckNotes(CheckNotes),
    /// The group did not match.
    Mismatch(MismatchStep),
    /// The account is being made, published and opened.
    Finishing(Finishing),
    /// How people see you: display name and username.
    Names(Names),
    /// The account is ready.
    Ready(Ready),
    /// The account that is already in the folder: its password.
    Unlock(Unlock),
    /// Restore from your recovery seed: the typed seed and its account.
    Restore(Restore),
}

/// Something that happened: one group per stage. A stage takes only the events
/// of its own group. The notices lie over every stage and have a group too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// For [`Stage::Welcome`].
    Welcome(WelcomeEvent),
    /// For [`Stage::ExistingAccount`].
    Existing(ExistingEvent),
    /// For [`Stage::Node`].
    Node(NodeEvent),
    /// For [`Stage::Protect`].
    Protect(ProtectEvent),
    /// For [`Stage::SeedGate`].
    SeedGate(SeedGateEvent),
    /// For [`Stage::SeedShown`].
    SeedShown(SeedShownEvent),
    /// For [`Stage::CheckNotes`].
    Check(CheckEvent),
    /// For [`Stage::Mismatch`].
    Mismatch(MismatchEvent),
    /// For [`Stage::Finishing`].
    Finishing(FinishingEvent),
    /// For [`Stage::Names`].
    Names(NamesEvent),
    /// For [`Stage::Ready`].
    Ready(ReadyEvent),
    /// For [`Stage::Unlock`].
    Unlock(UnlockEvent),
    /// For [`Stage::Restore`].
    Restore(RestoreEvent),
    /// For the stages that show a whole node ID: [`Stage::Node`] and the retry
    /// of [`Stage::Finishing`].
    NodeCopy(NodeCopyEvent),
    /// For the notices about the own devices, at any stage.
    Notices(NoticesEvent),
}

impl Event {
    /// `true` for the submit of a form that has a secret field. The fields of
    /// such a form are replaced after the submit, but for a new password that
    /// the step itself refuses ([`Next::keeping_the_form`]).
    const fn submits_a_secret_form(&self) -> bool {
        match self {
            Self::Protect(event) => event.submits_the_form(),
            Self::Check(event) => event.submits_the_form(),
            Self::Unlock(event) => event.submits_the_form(),
            Self::Restore(event) => event.submits_the_form(),
            Self::Welcome(_)
            | Self::Existing(_)
            | Self::Node(_)
            | Self::SeedGate(_)
            | Self::SeedShown(_)
            | Self::Mismatch(_)
            | Self::Finishing(_)
            | Self::Names(_)
            | Self::Ready(_)
            | Self::NodeCopy(_)
            | Self::Notices(_) => false,
        }
    }
}

/// What the driver must do after an event was taken. An effect carries no
/// secret: a password, a typed group or a typed seed travels beside it, in the
/// driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Nothing.
    None,
    /// Ask what the profile folder holds.
    CheckStart,
    /// Ask what the profile folder holds, before a restore starts in it.
    CheckFolder,
    /// Reach the node typed on a node form.
    CheckNode(NodeSite, NodeEntry),
    /// Save the node that was reached, as the entry node of the profile.
    SaveNode(NodeSite, ReachedNode),
    /// Look at the folder once more and, when it still takes a restore, save the
    /// node that was reached.
    SaveNodeOfARestore(ReachedNode),
    /// Ask the node that was reached whether it has the account the unlock
    /// opened, before it is saved.
    AskAccount(ReachedNode),
    /// Ask what protection a new profile gets on this device.
    ReadOffer,
    /// Hand the typed password to the backend for the check of a new profile.
    SetPassword(LowerTierChoice),
    /// Make a new seed and show it once.
    RevealSeed,
    /// Hand the typed group to the backend for the check.
    ConfirmGroup,
    /// Drop the seed.
    DiscardSeed,
    /// Cancel setup: drop the seed, the password and an open account.
    CancelSetup,
    /// Make the profile.
    CreateProfile(LowerTierChoice),
    /// Publish the account on the node.
    Publish(NodeAddress),
    /// Send the kept first records again, to the node they are signed for at
    /// this address.
    SendAgain(NodeAddress),
    /// Remove the held account that was never signed from the folder.
    RemoveUnfinished,
    /// Delete the key file that is alone in the folder.
    DeleteRemains,
    /// Close the window, and with it the app.
    CloseApp,
    /// Open the account for the last step.
    OpenSession,
    /// Publish the display name.
    PublishDisplayName(DisplayName),
    /// Publish the username in the chosen state.
    PublishUsername(UsernameText, Findable),
    /// Hand the open account to the app.
    OpenApp,
    /// Hand the typed password to the backend to open the account that is
    /// already in the folder.
    Unlock(UnlockPolicy),
    /// Hand the account the unlock opened to the app, open on this node.
    OpenUnlocked(NodeAddress),
    /// Read again whether this device belongs to the account the unlock
    /// opened, and the changes of its devices.
    ReadStateAgain,
    /// Hand the account of a removed device to the app, for reading only.
    OpenToRead,
    /// Close the account the unlock opened.
    CloseUnlocked,
    /// Hand the typed recovery seed to the backend, which reads it and asks no
    /// node.
    ReadSeed,
    /// Ask this node for the account of the seed the backend holds.
    FindAccount(NodeAddress, LowerTierChoice),
    /// Restore the account that was found, or go on with the restore that
    /// stopped in the folder.
    Restore,
    /// Ask whether the restore that stopped in the folder can be given up for this
    /// cause.
    AskToGiveUp(GiveUpCause),
    /// Hand the typed password to the backend, which gives that restore up.
    GiveUp,
    /// Open the restored account for the last step.
    OpenRestored,
    /// Drop the seed the backend holds for the restore.
    DiscardRestoreSeed,
    /// Copy the ID to the pasteboard. The answer comes back with `op`.
    CopyNodeId {
        /// The press.
        op: Op,
        /// The ID on screen.
        id: NodeId,
    },
    /// Read the state of this device and the changes that wait for an answer.
    ReadChanges,
    /// Store the answer for this change of the own devices.
    AnswerChange(OwnChangeId, OwnAnswer),
}

/// What [`FirstRun::apply`] did with an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The event was taken. The driver performs the effect.
    Moved(Effect),
    /// The event was refused. The stage and the session did not change.
    Refused(Refusal),
}

/// Why an event was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The event belongs to another stage.
    WrongStage,
    /// The stage waits for the backend: a second press does nothing.
    Busy,
    /// The stage is in no state that takes this event: an answer nobody
    /// waits for, or an action its screen does not offer now.
    Unexpected,
    /// Continue without the tick that says the seed is written down.
    NotAcknowledged,
    /// The control is not built yet. The part is named.
    NotBuilt(strings::NotBuilt),
}

/// The next state of the flow and the effect to perform.
#[derive(Debug)]
struct Next {
    /// The stage after the event.
    stage: Stage,
    /// The session after the event.
    session: Session,
    /// What the driver must do.
    effect: Effect,
    /// The press of a Copy button that stays: only the Copy events keep one.
    copy: Option<NodeCopy>,
    /// The submit handed nothing on, and what was typed stays in its fields.
    keeps_the_form: bool,
}

impl Next {
    /// To `stage`, with the session as it is and nothing to do.
    fn to(stage: Stage, session: &Session) -> Self {
        Self {
            stage,
            session: session.clone(),
            effect: Effect::None,
            copy: None,
            keeps_the_form: false,
        }
    }

    /// This step, on which the submitted form stays with what was typed in it.
    /// Only for a new password that was refused before anything was handed on.
    const fn keeping_the_form(mut self) -> Self {
        self.keeps_the_form = true;
        self
    }

    /// This step with the session `session`.
    fn keeping(mut self, session: Session) -> Self {
        self.session = session;
        self
    }

    /// This step with the press `copy` of a Copy button.
    fn copying(mut self, copy: NodeCopy) -> Self {
        self.copy = Some(copy);
        self
    }

    /// This step with the effect `effect`.
    fn then(mut self, effect: Effect) -> Self {
        self.effect = effect;
        self
    }
}

/// What a stage answers to an event: the next state, or why not.
type Step = Result<Next, Refusal>;

impl FirstRun {
    /// The flow at its start: the welcome.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stage: Stage::Welcome(Welcome::Idle),
            session: Session::new(),
            forms: FormGeneration::first(),
            shows: FormGeneration::first(),
            copy: None,
            next_copy: 0,
        }
    }

    /// The flow after the app was locked: the welcome, from which the launch
    /// check leads to the unlock gate, with the note the gate shows. No node
    /// goes over: the unlock reads the one of the account.
    #[must_use]
    pub fn after_lock(note: LockNote) -> Self {
        Self {
            stage: Stage::Welcome(Welcome::Idle),
            session: Session::after_lock(note),
            forms: FormGeneration::first(),
            shows: FormGeneration::first(),
            copy: None,
            next_copy: 0,
        }
    }

    /// The flow after the account data was deleted: the welcome, which says so.
    #[must_use]
    pub fn after_deletion() -> Self {
        Self {
            session: Session::after_deletion(Deleted::Account),
            ..Self::new()
        }
    }

    /// The flow at any state, for a test that draws that state or starts from
    /// it.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn at(stage: Stage, session: Session) -> Self {
        Self {
            stage,
            session,
            forms: FormGeneration::first(),
            shows: FormGeneration::first(),
            copy: None,
            next_copy: 0,
        }
    }

    /// Where the flow stands.
    #[must_use]
    pub const fn stage(&self) -> &Stage {
        &self.stage
    }

    /// Whether the first run is over: the app holds the open account.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        match &self.stage {
            Stage::Ready(Ready {
                phase: ReadyPhase::Opened,
                ..
            }) => true,
            Stage::Unlock(unlock) => unlock.is_opened(),
            Stage::Welcome(_)
            | Stage::ExistingAccount(_)
            | Stage::Node(_)
            | Stage::Protect(_)
            | Stage::SeedGate(_)
            | Stage::SeedShown(_)
            | Stage::CheckNotes(_)
            | Stage::Mismatch(_)
            | Stage::Finishing(_)
            | Stage::Names(_)
            | Stage::Ready(_)
            | Stage::Restore(_) => false,
        }
    }

    /// Whether the app holds the account of a device that was removed: it is
    /// open for reading only, and never as [`FirstRun::is_finished`].
    #[must_use]
    pub const fn is_opened_to_read(&self) -> bool {
        match &self.stage {
            Stage::Unlock(unlock) => unlock.is_opened_to_read(),
            Stage::Welcome(_)
            | Stage::ExistingAccount(_)
            | Stage::Node(_)
            | Stage::Protect(_)
            | Stage::SeedGate(_)
            | Stage::SeedShown(_)
            | Stage::CheckNotes(_)
            | Stage::Mismatch(_)
            | Stage::Finishing(_)
            | Stage::Names(_)
            | Stage::Ready(_)
            | Stage::Restore(_) => false,
        }
    }

    /// Whether the list of the saved nodes ends here, for the rest of the run: a
    /// password was accepted, a node was saved, or an account is being made.
    /// The list is the settings file of the start. From these moments on it can
    /// be old, and the gate that may follow is not the first one of the run.
    #[must_use]
    pub fn ends_the_saved_nodes(&self) -> bool {
        // An accepted password gives the number of an account that opens, or the
        // restore that stopped; the stages below are its other answers.
        self.session.account_number().is_some()
            || matches!(
                self.session.setup(),
                Setup::StoppedRestore | Setup::GivingUp(_)
            )
            || self.session.node().is_some()
            || match &self.stage {
                // An account is made here, or an unlock found one not finished.
                Stage::Finishing(_) => true,
                Stage::Unlock(unlock) => unlock.holds_an_unread_account(),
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
                | Stage::Restore(_) => false,
            }
    }

    /// What the flow keeps across its steps.
    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.session
    }

    /// The last press of a Copy button, while its page is on screen.
    #[must_use]
    pub const fn node_copy(&self) -> Option<&NodeCopy> {
        self.copy.as_ref()
    }

    /// The generation of the forms: the key of a form with a secret field.
    #[must_use]
    pub const fn forms(&self) -> FormGeneration {
        self.forms
    }

    /// The generation of the Show controls: their key, over a form that stays.
    #[must_use]
    pub const fn shows(&self) -> FormGeneration {
        self.shows
    }

    /// Takes an event. The only way the state changes.
    ///
    /// On [`Outcome::Refused`] the stage and the session are as before. The
    /// generation of the forms moves on every submit of a form with a secret
    /// field, also a refused one, and on every change of stage. One submit
    /// leaves it: a new password that the protect step refuses by itself moves
    /// the generation of the Show controls instead.
    pub fn apply(&mut self, event: Event) -> Outcome {
        let submits = event.submits_a_secret_form();
        let mut keeps_the_form = false;
        let (outcome, stage_changed) = match self.step(event) {
            Ok(next) => {
                keeps_the_form = next.keeps_the_form;
                let changed = discriminant(&next.stage) != discriminant(&self.stage);
                self.stage = next.stage;
                self.session = next.session;
                self.copy = next.copy;
                if matches!(next.effect, Effect::CopyNodeId { .. }) {
                    self.next_copy = self.next_copy.wrapping_add(1);
                }
                (Outcome::Moved(next.effect), changed)
            }
            Err(refusal) => (Outcome::Refused(refusal), false),
        };
        if keeps_the_form {
            self.shows = self.shows.next();
        }
        if (submits && !keeps_the_form) || stage_changed {
            self.forms = self.forms.next();
        }
        outcome
    }

    /// The next state for `event`, or why the event is refused.
    fn step(&self, event: Event) -> Step {
        let (stage, session) = (&self.stage, &self.session);
        match event {
            Event::Welcome(event) => welcome::route(stage, session, event),
            Event::Existing(event) => welcome::route_existing(stage, session, event),
            Event::Node(event) => node::route(stage, session, event),
            Event::Protect(event) => protect::route(stage, session, event),
            Event::SeedGate(event) => seed::route_gate(stage, session, event),
            Event::SeedShown(event) => seed::route_shown(stage, session, event),
            Event::Check(event) => check::route(stage, session, event),
            Event::Mismatch(event) => check::route_mismatch(stage, session, event),
            Event::Finishing(event) => finishing::route(stage, session, event),
            Event::Names(event) => names::route(stage, session, event),
            Event::Ready(event) => ready::route(stage, session, event),
            Event::Unlock(event) => unlock::route(stage, session, event),
            Event::Restore(event) => restore::route(stage, session, event),
            Event::NodeCopy(event) => node_copy::route(self, event),
            Event::Notices(event) => notices::route(stage, session, event),
        }
    }
}

impl Default for FirstRun {
    fn default() -> Self {
        Self::new()
    }
}
