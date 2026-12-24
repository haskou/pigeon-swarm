// SPDX-License-Identifier: AGPL-3.0-only
//! The Copy button beside the whole ID of a node that was reached: on the node
//! step, and on the retry after a publication that failed.
//!
//! These are the only events that keep the line of an answer. Every other event
//! the flow takes drops it, a next press or a page that is left alike.

use super::{Effect, Finishing, FirstRun, Next, NodeForm, Refusal, Stage, Step};
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::model::shell::Op;
use crate::port::first_run::NodeId;
use crate::port::public_copy::NotCopied;

/// What can happen with a Copy button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeCopyEvent {
    /// "Copy", under the ID on screen.
    Pressed,
    /// The write of the press `op` ended.
    Answered {
        /// The press.
        op: Op,
        /// Done, or not copied.
        answer: Result<(), NotCopied>,
    },
}

/// The Copy events of `flow`. The stage and the session stay as they are.
pub(super) fn route(flow: &FirstRun, event: NodeCopyEvent) -> Step {
    let shown = shown_id(&flow.stage)?;
    let stay = Next::to(flow.stage.clone(), &flow.session);
    match event {
        NodeCopyEvent::Pressed => {
            let id = shown.ok_or(Refusal::Unexpected)?.clone();
            let op = Op::new(flow.next_copy);
            Ok(stay
                .copying(NodeCopy::pressed(NodeBox::Reached, id.clone(), op))
                .then(Effect::CopyNodeId { op, id }))
        }
        NodeCopyEvent::Answered { op, answer } => flow
            .copy
            .as_ref()
            .and_then(|copy| copy.answered(op, answer))
            .map(|copy| stay.copying(copy))
            .ok_or(Refusal::Unexpected),
    }
}

/// The whole ID the screen of `stage` shows beside a Copy button, if it shows
/// one now. A stage that never shows one takes no Copy event.
fn shown_id(stage: &Stage) -> Result<Option<&NodeId>, Refusal> {
    match stage {
        Stage::Node(step) => Ok(step.form.id_to_compare()),
        Stage::Finishing(step) => Ok(retry_form(step).and_then(NodeForm::id_to_compare)),
        Stage::Welcome(_)
        | Stage::ExistingAccount(_)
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

/// The form of the retry. The form for another address of the same node shows
/// the end of an ID that is known, and no whole ID.
const fn retry_form(state: &Finishing) -> Option<&NodeForm> {
    match state {
        Finishing::NodeFault { form, .. } => Some(form),
        Finishing::Creating
        | Finishing::CreateFailed { .. }
        | Finishing::Publishing
        | Finishing::Opening
        | Finishing::NotConfirmed { .. }
        | Finishing::SendingAgain { .. }
        | Finishing::OpeningSent
        | Finishing::Unsendable { .. }
        | Finishing::NeverSigned
        | Finishing::AskingToRemove { .. }
        | Finishing::Removing
        | Finishing::NotAllRemoved(_)
        | Finishing::OpenFailed(_) => None,
    }
}
