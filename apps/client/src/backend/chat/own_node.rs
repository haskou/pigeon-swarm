// SPDX-License-Identifier: AGPL-3.0-only
//! Which node answers at the address of the own node, for the UI.
//!
//! The runtime reads its inbox on one node, the one of the session, and names
//! that node in each report. Only two calls are asked about it: the opening of
//! the inbox and the read of the inbox. Both dial the own node alone. A send
//! may dial the node of a contact, so its error is never looked at here.

use pigeon_sdk::HandleError;
use pigeon_sdk::error::SdkError;
use pigeon_sdk::node_address::{ConnectFailure, KnownNode, ReachError};

use super::super::mapping::reach_refusal;
use super::super::sdk_first_run::node::reached_of;
use super::account::Account;
use super::session::SharedState;
use crate::port::chat::{ChatEvent, NodeAnswer};
use crate::port::first_run::{IdOrigin, NodeRefusal};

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
        .and_then(|session| KnownNode::parse(&session.node).ok())
    else {
        return;
    };
    let node = reached_of(&known, IdOrigin::Saved);
    state.emit(ChatEvent::OwnNode {
        node: node.address().clone(),
        name_and_port: node.name_and_port().to_owned(),
        answer,
    });
}
