// SPDX-License-Identifier: AGPL-3.0-only
//! A node that is to become the entry node and does not have the account.
//!
//! The node is asked before it is saved (`NodeForm::ask`). One that has the
//! account is saved. When another node still serves the account the new one is
//! refused; when none does the person decides, with a box to tick; and with no
//! usable answer nothing is saved. The other uses of a [`NodeForm`] ask
//! nothing: their account is not published yet, or is looked for on the node.
//!
//! The refusal and the question stand only while an account cannot be published
//! on a second node, and go with their words (`port::account_at`).

use crate::model::first_run::node::FormWork;
use crate::model::first_run::strings::Notice;
use crate::model::first_run::{NodeForm, NodePhase, Refusal};
use crate::port::account_at::{AccountAt, Elsewhere};
use crate::port::first_run::{NodeRefusal, ReachedNode};
use crate::text::node_account::account as key;
use crate::text::{Key, NoArgs};

/// Why the person is asked about a node that does not have the account, and not
/// refused: no other node is known to serve it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Without {
    /// The node that is used now does not work.
    NotWorking,
    /// No node of the account is known.
    NoneKnown,
    /// The node that is used now does not have the account either.
    NeitherHas,
}

/// A press of the person in the question about such a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithoutPress {
    /// "Cancel", the cross, the backdrop or Escape.
    Stopped,
    /// "Use this node anyway", and whether the box was ticked.
    Used {
        /// The box was ticked.
        ticked: bool,
    },
}

/// What follows the answer about a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The node is saved.
    Save,
    /// Nothing is saved, and this says why.
    Refuse(NodeRefusal),
    /// The person decides.
    Decide(Without),
}

/// What follows `answer`.
pub(super) const fn verdict(answer: AccountAt) -> Verdict {
    match answer {
        AccountAt::Held => Verdict::Save,
        AccountAt::NotHeld(Elsewhere::Serves) => Verdict::Refuse(NodeRefusal::AccountElsewhere),
        AccountAt::NotHeld(Elsewhere::NotServing) => Verdict::Decide(Without::NotWorking),
        AccountAt::NotHeld(Elsewhere::NoneKnown) => Verdict::Decide(Without::NoneKnown),
        AccountAt::NotHeld(Elsewhere::NeitherHas) => Verdict::Decide(Without::NeitherHas),
        AccountAt::NotChecked => Verdict::Refuse(NodeRefusal::AccountNotChecked),
    }
}

impl NodeForm {
    /// The form after the person chose the node that was reached, for an account
    /// that is on a node already: the node is asked for the account first.
    ///
    /// # Errors
    /// [`Refusal::Busy`] while the backend works, [`Refusal::Unexpected`] when no
    /// node was reached.
    pub(super) fn ask(&self) -> Result<(Self, ReachedNode), Refusal> {
        match &self.phase {
            NodePhase::Reached(node) => {
                Ok((self.at(NodePhase::Asking(node.clone())), node.clone()))
            }
            NodePhase::Checking | NodePhase::Asking(_) | NodePhase::Saving(_) => Err(Refusal::Busy),
            NodePhase::Typing { .. } | NodePhase::Deciding(..) => Err(Refusal::Unexpected),
        }
    }

    /// The form after the answer about the node it asks.
    ///
    /// # Errors
    /// [`Refusal::Unexpected`] when no node is asked.
    pub(super) fn answered(&self, answer: AccountAt) -> Result<(Self, FormWork), Refusal> {
        let node = match &self.phase {
            NodePhase::Asking(node) => node,
            NodePhase::Typing { .. }
            | NodePhase::Checking
            | NodePhase::Reached(_)
            | NodePhase::Deciding(..)
            | NodePhase::Saving(_) => return Err(Refusal::Unexpected),
        };
        Ok(match verdict(answer) {
            Verdict::Save => self.saving(node),
            Verdict::Refuse(refusal) => (
                self.at(NodePhase::Typing {
                    problem: Some(refusal),
                }),
                FormWork::Nothing,
            ),
            Verdict::Decide(why) => (
                self.at(NodePhase::Deciding(node.clone(), why)),
                FormWork::Nothing,
            ),
        })
    }

    /// The form after a press in the question about its node.
    ///
    /// # Errors
    /// [`Refusal::Unexpected`] when the question is not open, and for "Use this
    /// node anyway" without the tick.
    pub(super) fn decided(&self, press: WithoutPress) -> Result<(Self, FormWork), Refusal> {
        let node = match &self.phase {
            NodePhase::Deciding(node, _) => node,
            NodePhase::Typing { .. }
            | NodePhase::Checking
            | NodePhase::Reached(_)
            | NodePhase::Asking(_)
            | NodePhase::Saving(_) => return Err(Refusal::Unexpected),
        };
        match press {
            WithoutPress::Stopped => {
                Ok((self.at(NodePhase::Reached(node.clone())), FormWork::Nothing))
            }
            WithoutPress::Used { ticked: true } => Ok(self.saving(node)),
            WithoutPress::Used { ticked: false } => Err(Refusal::Unexpected),
        }
    }

    /// Why the person is asked about the node of this form, and that node, while
    /// the question is open.
    #[must_use]
    pub const fn without(&self) -> Option<(&ReachedNode, Without)> {
        match &self.phase {
            NodePhase::Deciding(node, why) => Some((node, *why)),
            NodePhase::Typing { .. }
            | NodePhase::Checking
            | NodePhase::Reached(_)
            | NodePhase::Asking(_)
            | NodePhase::Saving(_) => None,
        }
    }

    /// The form that saves `node`.
    fn saving(&self, node: &ReachedNode) -> (Self, FormWork) {
        (
            self.at(NodePhase::Saving(node.clone())),
            FormWork::Save(node.clone()),
        )
    }

    /// This form in the phase `phase`.
    fn at(&self, phase: NodePhase) -> Self {
        Self {
            entry: self.entry.clone(),
            phase,
        }
    }
}

/// Why nothing was saved: another node has the account and serves it.
pub const REFUSED: Notice = Notice::warn(key::REFUSED_TITLE, key::REFUSED_TEXT);

/// Why nothing was saved: there was no usable answer. It is one text for every
/// cause, and never says that a node does not have the account.
pub const UNCHECKED: Notice = Notice::warn(key::UNCHECKED_TITLE, key::UNCHECKED_TEXT);

/// The node the account is open on says that it does not have the account.
pub const MISSING: Notice = Notice::warn(key::MISSING_TITLE, key::MISSING_TEXT);

/// The node the account opens on takes no new accounts, and opened no inbox.
pub const CLOSED: Notice = Notice::warn(key::CLOSED_TITLE, key::CLOSED_TEXT);

/// The first sentence of the question, which says why the person is asked.
#[must_use]
pub const fn first_sentence(why: Without) -> Key<NoArgs> {
    match why {
        Without::NotWorking => key::QUESTION_NOT_WORKING,
        Without::NoneKnown => key::QUESTION_NOT_KNOWN,
        Without::NeitherHas => key::QUESTION_NEITHER,
    }
}

#[cfg(test)]
mod tests;
