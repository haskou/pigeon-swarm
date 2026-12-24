// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node: the node is typed, reached, shown with the id its handshake
//! proved, and saved when the person uses it.
//!
//! The form is [`NodeForm`]: one state machine for the node step and for the
//! retry after a publication that failed. A node is taken in two presses: the
//! check reaches it and shows its id, and "Use this node" saves it. Nothing is
//! saved from a check that did not reach a node, and the only node that is
//! saved is the one the person was shown.
//!
//! The same step serves an account the unlock opened that keeps no node, or
//! whose node cannot be read: the person chooses one before the app takes the
//! account, and saving it makes it the node of the account. A node the settings
//! file lists is a start value of the field and no more. What follows an
//! accepted node and "Back" differ (see [`NodeFor`]).
//!
//! The restore of an account asks here for the node that has it: once before
//! the seed is typed, and again when the person wants to look on another node.
//! A restore that stopped half way starts here too, with the node it began with
//! in the field: that one node can always finish it.
//!
//! The save of the node of a new restore looks at the profile folder once more,
//! in the call that writes: another program can have made an account there since
//! the person chose the restore. Then nothing is written, and the flow stops at
//! the screen of a new folder.

use super::{
    Effect, Existing, Next, Protect, Refusal, Session, Setup, Stage, Step, Unlock, UnlockState,
    Welcome, restore, welcome,
};
use crate::model::account_at::{Without, WithoutPress};
use crate::port::account_at::AccountAt;
use crate::port::first_run::{
    AccountNumber, NodeEntry, NodeId, NodeRefusal, ProfileStart, ReachedNode, SavedNode,
};

/// Where a node form is, so an answer finds the screen that asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeSite {
    /// The node step.
    Step,
    /// The form for another address of the node of the account, after a
    /// publication that failed.
    Retry,
}

/// The state of a node form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeForm {
    /// What the field holds when the screen is drawn: the last text the person
    /// submitted.
    pub entry: NodeEntry,
    /// Where the form is.
    pub phase: NodePhase,
}

/// Where a node form is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodePhase {
    /// The field is open. `problem` says why the last submitted text was not
    /// taken.
    Typing {
        /// Why, when it was not.
        problem: Option<NodeRefusal>,
    },
    /// The backend reaches the node.
    Checking,
    /// The node answered. The person sees its id and may use it.
    Reached(ReachedNode),
    /// The person chose the node, and it is asked whether it has the account
    /// that is open.
    Asking(ReachedNode),
    /// The node does not have the account, and the person is asked whether to use
    /// it anyway.
    Deciding(ReachedNode, Without),
    /// The backend saves the node the person chose.
    Saving(ReachedNode),
}

/// What can happen on a node form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeFormEvent {
    /// "Connect", with the typed node.
    Submitted(NodeEntry),
    /// The backend reached the node, or could not.
    Reached(Result<ReachedNode, NodeRefusal>),
    /// "Use this node", on the node that was reached.
    UsePressed,
    /// The backend saved the node, or could not.
    Saved(Result<(), NodeRefusal>),
}

impl NodeFormEvent {
    /// `true` for a press of the person, `false` for an answer of the backend.
    #[must_use]
    pub const fn is_a_press(&self) -> bool {
        match self {
            Self::Submitted(_) | Self::UsePressed => true,
            Self::Reached(_) | Self::Saved(_) => false,
        }
    }
}

/// What a form asks the flow to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormWork {
    /// Nothing: the person acts next.
    Nothing,
    /// Reach the node typed.
    Check(NodeEntry),
    /// Save the node that was reached.
    Save(ReachedNode),
    /// The node is saved: the flow goes on with it.
    Accepted(ReachedNode),
}

impl NodeForm {
    /// A form with an empty field.
    #[must_use]
    pub const fn empty() -> Self {
        Self::typing(NodeEntry::typed(String::new()))
    }

    /// A form with `entry` in its field and no problem.
    #[must_use]
    pub const fn typing(entry: NodeEntry) -> Self {
        Self {
            entry,
            phase: NodePhase::Typing { problem: None },
        }
    }

    /// The form after `event`, and what to do next.
    ///
    /// # Errors
    /// [`Refusal::Busy`] for a press while the backend works,
    /// [`Refusal::Unexpected`] for an event the phase does not take.
    pub fn on(&self, event: NodeFormEvent) -> Result<(Self, FormWork), Refusal> {
        match event {
            NodeFormEvent::Submitted(entry) => match &self.phase {
                NodePhase::Typing { .. } => Ok((
                    Self {
                        entry: entry.clone(),
                        phase: NodePhase::Checking,
                    },
                    FormWork::Check(entry),
                )),
                NodePhase::Checking | NodePhase::Asking(_) | NodePhase::Saving(_) => {
                    Err(Refusal::Busy)
                }
                NodePhase::Reached(_) | NodePhase::Deciding(..) => Err(Refusal::Unexpected),
            },
            NodeFormEvent::Reached(result) => match (&self.phase, result) {
                (NodePhase::Checking, Ok(node)) => Ok((
                    Self {
                        entry: self.entry.clone(),
                        phase: NodePhase::Reached(node),
                    },
                    FormWork::Nothing,
                )),
                // The typed text stays in the field, so the person sees what
                // was refused and corrects it.
                (NodePhase::Checking, Err(refusal)) => {
                    Ok((self.refused(refusal), FormWork::Nothing))
                }
                (
                    NodePhase::Typing { .. }
                    | NodePhase::Reached(_)
                    | NodePhase::Asking(_)
                    | NodePhase::Deciding(..)
                    | NodePhase::Saving(_),
                    _,
                ) => Err(Refusal::Unexpected),
            },
            NodeFormEvent::UsePressed => match &self.phase {
                NodePhase::Reached(node) => Ok((
                    Self {
                        entry: self.entry.clone(),
                        phase: NodePhase::Saving(node.clone()),
                    },
                    FormWork::Save(node.clone()),
                )),
                NodePhase::Checking | NodePhase::Asking(_) | NodePhase::Saving(_) => {
                    Err(Refusal::Busy)
                }
                NodePhase::Typing { .. } | NodePhase::Deciding(..) => Err(Refusal::Unexpected),
            },
            NodeFormEvent::Saved(result) => match (&self.phase, result) {
                (NodePhase::Saving(node), Ok(())) => {
                    Ok((self.clone(), FormWork::Accepted(node.clone())))
                }
                (NodePhase::Saving(_), Err(refusal)) => {
                    Ok((self.refused(refusal), FormWork::Nothing))
                }
                (
                    NodePhase::Typing { .. }
                    | NodePhase::Checking
                    | NodePhase::Reached(_)
                    | NodePhase::Asking(_)
                    | NodePhase::Deciding(..),
                    _,
                ) => Err(Refusal::Unexpected),
            },
        }
    }

    /// The id of the node that was reached, when the form shows all of it to be
    /// compared.
    #[must_use]
    pub const fn id_to_compare(&self) -> Option<&NodeId> {
        match &self.phase {
            NodePhase::Reached(node)
            | NodePhase::Asking(node)
            | NodePhase::Deciding(node, _)
            | NodePhase::Saving(node)
                if node.is_to_compare() =>
            {
                Some(node.id())
            }
            NodePhase::Typing { .. }
            | NodePhase::Checking
            | NodePhase::Reached(_)
            | NodePhase::Asking(_)
            | NodePhase::Deciding(..)
            | NodePhase::Saving(_) => None,
        }
    }

    /// The form open again with `refusal` shown, the typed text kept.
    fn refused(&self, refusal: NodeRefusal) -> Self {
        Self {
            entry: self.entry.clone(),
            phase: NodePhase::Typing {
                problem: Some(refusal),
            },
        }
    }
}

/// The node step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStep {
    /// The form.
    pub form: NodeForm,
    /// The account the node is for.
    pub purpose: NodeFor,
}

/// The account a node step is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeFor {
    /// The account the first run is about to make.
    NewAccount,
    /// The account the unlock opened, which the backend holds open until the
    /// app takes it or the person goes back.
    OpenedAccount {
        /// The account keeps a node that could not be read: the step says so.
        /// Nothing is written before the person saves another one.
        unreadable: bool,
    },
    /// The account of a recovery seed that was not typed yet.
    Restore,
    /// The account of the recovery seed the backend holds, which is looked for
    /// on another node.
    RestoreElsewhere {
        /// Its account number.
        number: AccountNumber,
    },
    /// The account whose restore stopped half way in this folder. Its password
    /// is known, so the seed comes next.
    StoppedRestore,
}

impl NodeFor {
    /// Whether the account is open, so it is on a node already: the node of the
    /// step is asked for it before it is saved. Every other account is not
    /// published yet, or is looked for on the node next.
    const fn is_opened(&self) -> bool {
        match self {
            Self::OpenedAccount { .. } => true,
            Self::NewAccount
            | Self::Restore
            | Self::RestoreElsewhere { .. }
            | Self::StoppedRestore => false,
        }
    }
}

impl NodeStep {
    /// The step with the node of the session in its field, or an empty field
    /// when none was accepted yet.
    pub(super) fn for_session(session: &Session) -> Self {
        Self {
            form: session.node().map_or_else(NodeForm::empty, |node| {
                NodeForm::typing(NodeEntry::from(node))
            }),
            purpose: match session.setup() {
                Setup::NewAccount => NodeFor::NewAccount,
                Setup::Restore => NodeFor::Restore,
                Setup::StoppedRestore | Setup::GivingUp(_) => NodeFor::StoppedRestore,
            },
        }
    }

    /// The step for another node of the account `number`, whose seed the
    /// backend holds. The field is empty: the last node had no answer.
    pub(super) const fn for_the_restore_elsewhere(number: AccountNumber) -> Self {
        Self {
            form: NodeForm::empty(),
            purpose: NodeFor::RestoreElsewhere { number },
        }
    }

    /// The step for a restore that stopped, with `entry`, the node it began
    /// with, in its field.
    pub(super) const fn for_the_stopped_restore(entry: NodeEntry) -> Self {
        Self {
            form: NodeForm::typing(entry),
            purpose: NodeFor::StoppedRestore,
        }
    }

    /// The step for an account that keeps no node, with `listed`, the first
    /// node of the settings file, in its field. The field gets the name and
    /// port only: the file is no proof of an id, so the node that answers is
    /// shown with its whole id.
    pub(super) fn for_account_with_no_node(listed: Option<&SavedNode>) -> Self {
        Self {
            form: NodeForm::typing(listed_entry(listed)),
            purpose: NodeFor::OpenedAccount { unreadable: false },
        }
    }

    /// The step for an account whose node cannot be read, with an empty field.
    pub(super) const fn for_account_with_unread_node() -> Self {
        Self {
            form: NodeForm::empty(),
            purpose: NodeFor::OpenedAccount { unreadable: true },
        }
    }
}

/// The name and port of `listed`, the first node of the settings file, as the
/// text of the field; nothing when the file lists none.
pub(super) fn listed_entry(listed: Option<&SavedNode>) -> NodeEntry {
    NodeEntry::typed(listed.map_or_else(String::new, |node| node.name_and_port().to_owned()))
}

/// What can happen on the node step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    /// "Back". For an opened account it closes the account, for a seed that is
    /// held it drops the seed, and for a restore that stopped it drops the
    /// password.
    BackPressed,
    /// An event of the form.
    Form(NodeFormEvent),
    /// The node of a restore was not saved: the folder takes no restore any more,
    /// and holds this.
    FolderTaken(ProfileStart),
    /// The answer whether the node that was reached has the account the unlock
    /// opened.
    AccountAsked(AccountAt),
    /// A press in the question about a node that does not have it.
    Without(WithoutPress),
}

/// The node events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: NodeEvent) -> Step {
    match stage {
        Stage::Node(node) => on(node, session, event),
        Stage::Welcome(_)
        | Stage::ExistingAccount(_)
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Restore(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(state: &NodeStep, session: &Session, event: NodeEvent) -> Step {
    match event {
        // The question lies over the step: "Cancel" answers it first.
        NodeEvent::BackPressed if state.form.without().is_some() => Err(Refusal::Unexpected),
        NodeEvent::BackPressed => Ok(back(state, session)),
        NodeEvent::Form(NodeFormEvent::UsePressed) if state.purpose.is_opened() => {
            let (form, node) = state.form.ask()?;
            Ok(stay(state, session, form).then(Effect::AskAccount(node)))
        }
        NodeEvent::Form(event) => state.form.on(event).map(|done| after(state, session, done)),
        NodeEvent::AccountAsked(answer) => {
            let done = state.form.answered(answer)?;
            Ok(after(state, session, done))
        }
        NodeEvent::Without(press) => {
            let done = state.form.decided(press)?;
            Ok(after(state, session, done))
        }
        NodeEvent::FolderTaken(start) => match &state.form.phase {
            NodePhase::Saving(_) if is_for_a_new_restore(&state.purpose, session) => {
                let session = session.after_stop(session.seed_history());
                Ok(welcome::after_look(start, &session).then(Effect::CancelSetup))
            }
            NodePhase::Typing { .. }
            | NodePhase::Checking
            | NodePhase::Reached(_)
            | NodePhase::Asking(_)
            | NodePhase::Deciding(..)
            | NodePhase::Saving(_) => Err(Refusal::Unexpected),
        },
    }
}

/// The step `state` with `form` in it.
fn stay(state: &NodeStep, session: &Session, form: NodeForm) -> Next {
    let step = NodeStep {
        form,
        purpose: state.purpose.clone(),
    };
    Next::to(Stage::Node(step), session)
}

/// The flow after the form came to `form` and asks for `work`.
fn after(state: &NodeStep, session: &Session, (form, work): (NodeForm, FormWork)) -> Next {
    let stay = stay(state, session, form);
    match work {
        FormWork::Nothing => stay,
        FormWork::Check(entry) => stay.then(Effect::CheckNode(NodeSite::Step, entry)),
        FormWork::Save(node) if is_for_a_new_restore(&state.purpose, session) => {
            stay.then(Effect::SaveNodeOfARestore(node))
        }
        FormWork::Save(node) => stay.then(Effect::SaveNode(NodeSite::Step, node)),
        FormWork::Accepted(node) => accepted(&state.purpose, session, &node),
    }
}

/// Whether the node is for a restore that has no profile in the folder yet. The
/// profile of one that stopped is the one in the folder.
const fn is_for_a_new_restore(purpose: &NodeFor, session: &Session) -> bool {
    match purpose {
        NodeFor::Restore => true,
        NodeFor::RestoreElsewhere { .. } => matches!(session.setup(), Setup::Restore),
        NodeFor::NewAccount | NodeFor::OpenedAccount { .. } | NodeFor::StoppedRestore => false,
    }
}

fn back(state: &NodeStep, session: &Session) -> Next {
    match &state.purpose {
        NodeFor::NewAccount => Next::to(Stage::Welcome(Welcome::Idle), session),
        // The account is closed and the gate asks for the password again.
        // Nothing of the opened account is kept but the level it named.
        NodeFor::OpenedAccount { .. } => {
            let gate = Unlock::fresh(session.tier());
            Next::to(Stage::Unlock(gate), &Session::new()).then(Effect::CloseUnlocked)
        }
        NodeFor::Restore => Next::to(
            Stage::ExistingAccount(Existing::Choosing),
            &session.leading_to(Setup::NewAccount),
        ),
        NodeFor::RestoreElsewhere { .. } => restore::back_to_the_field(session),
        // The gate asks for the password again, and the folder is as it was.
        NodeFor::StoppedRestore => {
            let gate = Unlock::fresh(session.tier());
            Next::to(Stage::Unlock(gate), &Session::new()).then(Effect::CancelSetup)
        }
    }
}

/// The flow after the node was saved: the node of the session is the one the
/// person was shown.
fn accepted(purpose: &NodeFor, session: &Session, node: &ReachedNode) -> Next {
    let address = node.address().clone();
    let mut session = session.clone();
    session.node = Some(address.clone());
    match purpose {
        NodeFor::NewAccount | NodeFor::Restore => {
            Next::to(Stage::Protect(Protect::Reading), &session.without_offer())
                .then(Effect::ReadOffer)
        }
        NodeFor::RestoreElsewhere { number } => restore::looking(number.clone(), &session),
        NodeFor::StoppedRestore => restore::to_the_field(&session),
        NodeFor::OpenedAccount { .. } => {
            let gate = Unlock::fresh(session.tier()).at(UnlockState::Opening);
            Next::to(Stage::Unlock(gate), &session).then(Effect::OpenUnlocked(address))
        }
    }
}
