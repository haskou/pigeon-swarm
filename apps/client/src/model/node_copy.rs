// SPDX-License-Identifier: AGPL-3.0-only
//! The press of a Copy button beside a whole node ID, and its answer.
//!
//! The write to the pasteboard takes time and can fail, and the page can change
//! before it ends. So a press keeps the box it was pressed under, the ID it
//! copied and a number of its own, and its answer is one line under that box
//! only while that box shows that ID. The first run and the shell each keep the
//! last press: a newer press takes its place, and leaving the page drops it.
//!
//! The line speaks of the pasteboard. It never says that the ID is the right
//! one: the person compares it.

use super::shell::Op;
use crate::port::first_run::NodeId;
use crate::port::public_copy::NotCopied;
use crate::text::copied::CopyAnswer;
use crate::text::first_run::node as key;
use crate::text::shell::nodes as nodes_key;
use crate::text::{Key, NoArgs};

/// The box a whole node ID is shown in, named by its place. The saved ID is on
/// the page and in the question over it, so the ID alone names no box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeBox {
    /// The node that was just reached: on the node step of the first run, on
    /// the retry after a publication that failed, and on the form of the Nodes
    /// page.
    Reached,
    /// The saved ID, on the Nodes page.
    Saved,
    /// The ID that answered in place of the saved one, on the Nodes page.
    Answered,
    /// The saved ID, in the question about the new node.
    QuestionSaved,
    /// The new ID, in the question about the new node.
    QuestionNew,
}

impl NodeBox {
    /// Every box, for a test that walks them.
    pub const ALL: [Self; 5] = [
        Self::Reached,
        Self::Saved,
        Self::Answered,
        Self::QuestionSaved,
        Self::QuestionNew,
    ];

    /// The label over the box.
    #[must_use]
    pub const fn label(self) -> Key<NoArgs> {
        match self {
            Self::Reached => key::ID_LABEL,
            Self::Saved | Self::QuestionSaved => nodes_key::SAVED_ID,
            Self::Answered => nodes_key::ANSWERED_ID,
            Self::QuestionNew => nodes_key::NEW_ID,
        }
    }

    /// The spoken name of the Copy button of the box: a whole message for each
    /// box, never "Copy" joined with the label.
    #[must_use]
    pub const fn copy_name(self) -> Key<NoArgs> {
        match self {
            Self::Reached => key::COPY_ID,
            Self::Saved | Self::QuestionSaved => nodes_key::COPY_SAVED_ID,
            Self::Answered => nodes_key::COPY_ANSWERED_ID,
            Self::QuestionNew => nodes_key::COPY_NEW_ID,
        }
    }
}

/// The last press of a Copy button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCopy {
    place: NodeBox,
    id: NodeId,
    op: Op,
    answer: Option<Result<(), NotCopied>>,
}

impl NodeCopy {
    /// The press under `place`, which showed `id`. `op` is a number no other
    /// press of this run has.
    #[must_use]
    pub const fn pressed(place: NodeBox, id: NodeId, op: Op) -> Self {
        Self {
            place,
            id,
            op,
            answer: None,
        }
    }

    /// This press with its answer, or `None` when `op` is another press or the
    /// answer came already.
    #[must_use]
    pub fn answered(&self, op: Op, answer: Result<(), NotCopied>) -> Option<Self> {
        (self.op == op && self.answer.is_none()).then(|| Self {
            answer: Some(answer),
            ..self.clone()
        })
    }

    /// The box that was pressed.
    #[must_use]
    pub const fn place(&self) -> NodeBox {
        self.place
    }

    /// The ID that was copied.
    #[must_use]
    pub const fn id(&self) -> &NodeId {
        &self.id
    }

    /// The line under the box `place` that shows `id` now: nothing under another
    /// box, for another ID, and while the write runs.
    #[must_use]
    pub fn line(&self, place: NodeBox, id: &NodeId) -> CopyAnswer {
        if self.place != place || self.id != *id {
            return CopyAnswer::Nothing;
        }
        match self.answer {
            None => CopyAnswer::Nothing,
            Some(Ok(())) => CopyAnswer::Copied,
            Some(Err(NotCopied)) => CopyAnswer::NotCopied,
        }
    }
}

#[cfg(test)]
mod tests;
