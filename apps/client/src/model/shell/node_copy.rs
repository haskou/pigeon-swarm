// SPDX-License-Identifier: AGPL-3.0-only
//! The Copy buttons beside the whole node IDs of the Nodes page and of its
//! question.
//!
//! The line of an answer goes with the next press the shell takes, whatever it
//! is, and as soon as its box is no longer on screen with the same ID.

use super::settings::require_page;
use super::{Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::model::node_copy::{NodeBox, NodeCopy};
use crate::port::first_run::NodeId;
use crate::port::public_copy::NotCopied;

/// "Copy" under the box `place`. A box of the page takes no press while the
/// question covers it.
pub(super) fn press(shell: &Shell, place: NodeBox) -> Step {
    let covered = match place {
        NodeBox::Reached | NodeBox::Saved | NodeBox::Answered => shell.nodes.dialog.is_some(),
        NodeBox::QuestionSaved | NodeBox::QuestionNew => false,
    };
    if covered {
        return Err(Refusal::Unexpected);
    }
    let id = shell.node_id_in(place).ok_or(Refusal::Unexpected)?.clone();
    let mut next = shell.clone();
    let op = next.take_op();
    next.node_copy = Some(NodeCopy::pressed(place, id.clone(), op));
    Ok((next, ShellEffect::CopyNodeId { op, id }))
}

/// The answer of the press `op`. It changes the line of that press and nothing
/// else.
pub(super) fn answered(shell: &Shell, op: Op, answer: Result<(), NotCopied>) -> Step {
    let copy = shell
        .node_copy
        .as_ref()
        .and_then(|copy| copy.answered(op, answer))
        .ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    next.node_copy = Some(copy);
    Ok((next, ShellEffect::None))
}

impl Shell {
    /// The whole ID the box `place` shows now.
    fn node_id_in(&self, place: NodeBox) -> Option<&NodeId> {
        require_page(self, Page::Nodes).ok()?;
        self.nodes.id_in(place)
    }

    /// This shell with no press of a Copy button kept: another control was
    /// pressed.
    pub(super) fn without_node_copy(&self) -> Self {
        Self {
            node_copy: None,
            ..self.clone()
        }
    }

    /// Drops the press whose box is gone, or shows another ID now.
    pub(super) fn drop_stale_node_copy(&mut self) {
        let stale = self
            .node_copy
            .as_ref()
            .is_some_and(|copy| self.node_id_in(copy.place()) != Some(copy.id()));
        if stale {
            self.node_copy = None;
        }
    }
}
