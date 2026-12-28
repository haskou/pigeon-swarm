// SPDX-License-Identifier: AGPL-3.0-only
//! The own node: the two port calls on the node the account keeps, and which
//! node answers at the address of the one it is open on.
//!
//! The node the account keeps is its record in the encrypted profile. Keeping
//! another one changes the next unlock and not the open session.
//!
//! The runtime reads its inbox on one node, the one of the session, and names
//! that node in each report. Only three calls are asked about it: the question
//! before the opening of the inbox ([`ask`]), the opening and the read of the
//! inbox. All dial the own node alone. A send may dial the node of a contact, so
//! its error is never looked at here.

use pigeon_sdk::error::SdkError;
use pigeon_sdk::node_address::{ConnectFailure, KnownNode, ReachError, reach_node};
use pigeon_sdk::port::NodeProbe;
use pigeon_sdk::{Handle, HandleError};

use super::super::connector;
use super::super::mapping::reach_refusal;
use super::super::sdk_first_run::node::{keep, kept, saved_of};
use super::account::Account;
use super::mapping::start_reach;
use super::session::SharedState;
use crate::port::chat::{ChatEvent, NodeAnswer, StartFault};
use crate::port::first_run::{NodeRefusal, ReachedNode, SavedNode};

/// The port call `kept_node`.
pub(super) async fn kept_node(shared: &SharedState) -> Result<Option<SavedNode>, NodeRefusal> {
    let handle = open_handle(shared).ok_or(NodeRefusal::Malformed)?;
    kept(handle.stored_node().await)
}

/// The port call `keep_node`.
pub(super) async fn keep_node(shared: &SharedState, node: &ReachedNode) -> Result<(), NodeRefusal> {
    let handle = open_handle(shared).ok_or(NodeRefusal::NotSaved)?;
    keep(&handle, node).await
}

/// The open account, while the runtime holds one.
fn open_handle(shared: &SharedState) -> Option<Handle> {
    let state = shared.borrow();
    state.session.as_ref().map(|session| session.handle.clone())
}

/// Why the own node did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotItself {
    /// Another node answered at its address.
    Another,
    /// No node answered, or not as one does.
    Fault(StartFault),
}

impl NotItself {
    /// The fault of a start that found this.
    pub(super) const fn fault(self) -> StartFault {
        match self {
            // The own node is not there. It can come back.
            Self::Another => StartFault::Unreachable,
            Self::Fault(fault) => fault,
        }
    }
}

/// Asks the node `node` for its id, on a connection of its own that names no
/// account, and closes it.
///
/// The library runs one command at a time, beside which it answers a read of the
/// profile, and the opening of an inbox to its end, for as long as a silent node
/// takes to time out. Asked first, a node that is away holds up no command. An
/// address in another form than the one of a saved node names no id to compare:
/// it is left to the opening.
pub(super) async fn ask(node: &str) -> Result<(), NotItself> {
    ask_on(&connector::probe(), node).await
}

/// [`ask`] on `probe`.
pub(super) async fn ask_on<P: NodeProbe>(probe: &P, node: &str) -> Result<(), NotItself> {
    let Ok(known) = KnownNode::parse(node) else {
        return Ok(());
    };
    reach_node(probe, known.endpoint(), Some(*known.peer_id()))
        .await
        .map(|_| ())
        .map_err(|error| not_itself(&error))
}

/// What a node that was not reached for `error` is to the start.
fn not_itself(error: &ReachError) -> NotItself {
    match error {
        ReachError::DifferentNodeAnswered(_)
        | ReachError::Connect(ConnectFailure::NodeIdChanged) => NotItself::Another,
        ReachError::Transport(transport) => NotItself::Fault(start_reach(transport)),
        ReachError::Address(_) => NotItself::Fault(StartFault::Unclassified),
        _ => NotItself::Fault(StartFault::Unreachable),
    }
}

/// Whether `error`, of a call that dials the own node alone, says that another
/// node answered there: one that proved another id than the saved one.
pub(super) fn another_answered(error: &HandleError) -> bool {
    let HandleError::Sdk(SdkError::Transport(transport)) = error else {
        return false;
    };
    ConnectFailure::of(transport)
        .map(|failure| reach_refusal(ReachError::Connect(failure), None))
        .is_some_and(|refusal| refusal == NodeRefusal::IdChanged)
}

/// Tells the UI which node answered at the address of the node of the session.
/// Nothing is told without a session, or of a node that is not in the stored
/// form: such an address names no id that another node could differ from.
pub(super) fn tell<A: Account>(shared: &SharedState<A>, answer: NodeAnswer) {
    let state = shared.borrow();
    let Some(known) = state
        .session
        .as_ref()
        .and_then(|session| KnownNode::parse(session.node.as_deref()?).ok())
    else {
        return;
    };
    let node = saved_of(&known);
    state.emit(ChatEvent::OwnNode {
        node: node.address().clone(),
        name_and_port: node.name_and_port().to_owned(),
        answer,
    });
}
