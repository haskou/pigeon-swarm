// SPDX-License-Identifier: AGPL-3.0-only
//! The node that is to be used is asked for the account before it is saved, in
//! the form and in the question about a new ID.
//!
//! Every way back works while the node is asked: nothing was written, and an
//! answer that comes after it has no operation that waits for it.

use super::super::settings::{Page, require_page};
use super::{
    NewStep, Question, Refusal, Shell, ShellEffect, Step, UseNew, form_refusal, open_dialog,
    require_op, worked,
};
use crate::model::account_at::{Verdict, Without, WithoutPress, verdict};
use crate::port::account_at::AccountAt;
use crate::port::first_run::ReachedNode;

/// "Save and use this node" on the node that was reached.
pub(in crate::model::shell) fn use_node(shell: &Shell) -> Step {
    require_page(shell, Page::Nodes)?;
    let form = shell.nodes.change.as_ref().ok_or(Refusal::Unexpected)?;
    let (form, node) = form.ask().map_err(form_refusal)?;
    let mut next = shell.clone();
    let op = next.take_op();
    next.nodes.change = Some(form);
    next.nodes.form_op = Some(op);
    Ok((next, ShellEffect::AskAccount { op, node }))
}

/// The answer of `account_at` of the operation `op`.
pub(in crate::model::shell) fn asked(shell: &Shell, op: super::Op, answer: AccountAt) -> Step {
    if let Ok(dialog) = open_dialog(shell) {
        if dialog.step != NewStep::Asking(op) {
            return Err(Refusal::Unexpected);
        }
        return Ok(match verdict(answer) {
            Verdict::Save => saving(shell, dialog),
            Verdict::Refuse(refusal) => (
                at(shell, dialog, NewStep::Open, Some(refusal)),
                ShellEffect::None,
            ),
            Verdict::Decide(why) => (
                at(shell, dialog, NewStep::Without(why), None),
                ShellEffect::None,
            ),
        });
    }
    require_page(shell, Page::Nodes)?;
    require_op(shell, op)?;
    let form = shell.nodes.change.as_ref().ok_or(Refusal::Unexpected)?;
    let (form, work) = form.answered(answer).map_err(form_refusal)?;
    Ok(worked(shell, form, work))
}

/// A press in the question about a node that does not have the account. "Cancel"
/// goes back to the node that was reached, or closes the question about the new
/// ID with it.
pub(in crate::model::shell) fn press(shell: &Shell, press: WithoutPress) -> Step {
    if let Ok(dialog) = open_dialog(shell) {
        if !matches!(dialog.step, NewStep::Without(_)) {
            return Err(Refusal::Unexpected);
        }
        return match press {
            WithoutPress::Stopped => super::keep_saved(shell),
            WithoutPress::Used { ticked: true } => Ok(saving(shell, dialog)),
            WithoutPress::Used { ticked: false } => Err(Refusal::Unexpected),
        };
    }
    require_page(shell, Page::Nodes)?;
    let form = shell.nodes.change.as_ref().ok_or(Refusal::Unexpected)?;
    let (form, work) = form.decided(press).map_err(form_refusal)?;
    Ok(worked(shell, form, work))
}

/// The question about the new ID, after its box was ticked: the node is asked.
pub(super) fn ask_the_new_one(shell: &Shell, dialog: &UseNew) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let op = next.take_op();
    let node = dialog.different.answered_node().clone();
    let next = at(&next, dialog, NewStep::Asking(op), None);
    (next, ShellEffect::AskAccount { op, node })
}

/// The node of the question is saved.
fn saving(shell: &Shell, dialog: &UseNew) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let op = next.take_op();
    let node = dialog.different.answered_node().clone();
    let next = at(&next, dialog, NewStep::Saving(op), None);
    (next, ShellEffect::SaveNode { op, node })
}

/// `shell` with the question `dialog` at `step`.
pub(super) fn at(
    shell: &Shell,
    dialog: &UseNew,
    step: NewStep,
    problem: Option<crate::port::first_run::NodeRefusal>,
) -> Shell {
    let mut next = shell.clone();
    next.nodes.dialog = Some(Box::new(Question::UseNew(UseNew {
        different: dialog.different.clone(),
        step,
        problem,
    })));
    next
}

impl super::NodesPage {
    /// The node that does not have the account and why the person is asked about
    /// it, while that question is open: over the form, or in the place of the
    /// question about the new ID.
    #[must_use]
    pub fn without(&self) -> Option<(&ReachedNode, Without)> {
        let form = self.change.as_ref().and_then(|form| form.without());
        form.or_else(|| {
            let open = self.use_new()?;
            match open.step {
                NewStep::Without(why) => Some((open.different.answered_node(), why)),
                NewStep::Open | NewStep::Asking(_) | NewStep::Saving(_) => None,
            }
        })
    }

    /// Whether a question lies over the page.
    #[must_use]
    pub fn question_open(&self) -> bool {
        self.dialog.is_some() || self.without().is_some()
    }
}
