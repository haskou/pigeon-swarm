// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node: the address is typed and checked. No node is contacted
//! here; the first contact is the publication of the account.
//!
//! The same step serves an account the unlock opened: the library keeps no
//! node, and the client reads no file that could, so an opened account asks
//! for its node before the app takes it. Only what follows an accepted
//! address and "Back" differ (see [`NodeFor`]).

use super::{Effect, Next, Protect, Refusal, Session, Stage, Step, Unlock, UnlockState, Welcome};
use crate::port::first_run::{NodeAddress, NodeEntry, NodeRefusal};

/// The node step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStep {
    /// What the address field holds when the screen is drawn: the last text
    /// the person submitted, or the accepted address when they come back.
    pub entry: NodeEntry,
    /// Why the last submitted text was refused.
    pub problem: Option<NodeRefusal>,
    /// The account the node is for.
    pub purpose: NodeFor,
}

/// The account a node step is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeFor {
    /// The account the first run is about to make.
    NewAccount,
    /// The account the unlock opened, which the backend holds open until the
    /// app takes it or the person goes back.
    OpenedAccount,
}

impl NodeStep {
    /// The step with the address of the session in its field, or an empty
    /// field when no address was accepted yet.
    pub(super) fn for_session(session: &Session) -> Self {
        Self {
            entry: session
                .node()
                .map_or_else(|| NodeEntry::typed(String::new()), NodeEntry::from),
            problem: None,
            purpose: NodeFor::NewAccount,
        }
    }

    /// The step for the account the unlock opened, with an empty field.
    pub(super) const fn for_opened_account() -> Self {
        Self {
            entry: NodeEntry::typed(String::new()),
            problem: None,
            purpose: NodeFor::OpenedAccount,
        }
    }
}

/// What can happen on the node step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    /// "Back". For an opened account it closes the account.
    BackPressed,
    /// "Connect", with the typed address.
    Submitted(NodeEntry),
    /// The backend checked the typed address.
    Checked(Result<NodeAddress, NodeRefusal>),
}

/// The node events, on the stage the flow is at.
pub(super) fn route(stage: &Stage, session: &Session, event: NodeEvent) -> Step {
    match stage {
        Stage::Node(node) => Ok(on(node, session, event)),
        Stage::Welcome(_)
        | Stage::ExistingAccount
        | Stage::Protect(_)
        | Stage::SeedGate(_)
        | Stage::SeedShown(_)
        | Stage::CheckNotes(_)
        | Stage::Mismatch(_)
        | Stage::Finishing(_)
        | Stage::Names(_)
        | Stage::Ready(_)
        | Stage::Unlock(_) => Err(Refusal::WrongStage),
    }
}

fn on(state: &NodeStep, session: &Session, event: NodeEvent) -> Next {
    match event {
        NodeEvent::BackPressed => match state.purpose {
            NodeFor::NewAccount => Next::to(Stage::Welcome(Welcome::Idle), session),
            // The account is closed and the gate asks for the password again.
            // Nothing of the opened account is kept but the level it named.
            NodeFor::OpenedAccount => {
                let gate = Unlock::fresh(session.tier());
                Next::to(Stage::Unlock(gate), &Session::new()).then(Effect::CloseUnlocked)
            }
        },
        NodeEvent::Submitted(entry) => {
            let checking = NodeStep {
                entry: entry.clone(),
                problem: None,
                purpose: state.purpose,
            };
            Next::to(Stage::Node(checking), session).then(Effect::CheckNode(entry))
        }
        NodeEvent::Checked(Ok(address)) => {
            let mut session = session.clone();
            session.node = Some(address.clone());
            match state.purpose {
                NodeFor::NewAccount => {
                    Next::to(Stage::Protect(Protect::Reading), &session.without_offer())
                        .then(Effect::ReadOffer)
                }
                NodeFor::OpenedAccount => {
                    let gate = Unlock::fresh(session.tier()).at(UnlockState::Opening);
                    Next::to(Stage::Unlock(gate), &session).then(Effect::OpenUnlocked(address))
                }
            }
        }
        NodeEvent::Checked(Err(refusal)) => {
            // The typed text stays in the field, so the person sees what was
            // refused and corrects it.
            let refused = NodeStep {
                entry: state.entry.clone(),
                problem: Some(refusal),
                purpose: state.purpose,
            };
            Next::to(Stage::Node(refused), session)
        }
    }
}
