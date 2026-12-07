// SPDX-License-Identifier: AGPL-3.0-only
//! Choose a node: the address is typed and checked. No node is contacted
//! here; the first contact is the publication of the account.

use super::{Effect, Next, Protect, Refusal, Session, Stage, Step, Welcome};
use crate::port::first_run::{NodeAddress, NodeEntry, NodeRefusal};

/// The node step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStep {
    /// What the address field holds when the screen is drawn: the last text
    /// the person submitted, or the accepted address when they come back.
    pub entry: NodeEntry,
    /// Why the last submitted text was refused.
    pub problem: Option<NodeRefusal>,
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
        }
    }
}

/// What can happen on the node step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    /// "Back".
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
        NodeEvent::BackPressed => Next::to(Stage::Welcome(Welcome::Idle), session),
        NodeEvent::Submitted(entry) => {
            let checking = NodeStep {
                entry: entry.clone(),
                problem: None,
            };
            Next::to(Stage::Node(checking), session).then(Effect::CheckNode(entry))
        }
        NodeEvent::Checked(Ok(address)) => {
            let mut session = session.clone();
            session.node = Some(address);
            Next::to(Stage::Protect(Protect::editing()), &session)
        }
        NodeEvent::Checked(Err(refusal)) => {
            // The typed text stays in the field, so the person sees what was
            // refused and corrects it.
            let refused = NodeStep {
                entry: state.entry.clone(),
                problem: Some(refusal),
            };
            Next::to(Stage::Node(refused), session)
        }
    }
}
