// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a saved node that is not the one of the account: the question
//! about the node of one row, and what its answer does to the page.
//!
//! Nothing is removed without the question. The node of the account is read
//! again from the encrypted profile at the removal, by the driver: what the page
//! drew only says which rows have a button.

use super::super::settings::{Page, require_page};
use super::super::{Op, Refusal, Shell, ShellEffect, Step};
use super::{News, NodePlace, Question};
use crate::port::first_run::{NotRemoved, SavedNode};

/// The question "Remove this node?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveNode {
    /// The node of the row that was pressed.
    pub node: SavedNode,
    /// The node is being removed, for the operation `op`.
    pub removing: Option<Op>,
}

/// A press about the removal of a saved node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalPress {
    /// "Remove" on the row at this place of the other saved nodes.
    Ask(NodePlace),
    /// "Keep the node", the cross, the backdrop or Escape of the question.
    Keep,
    /// "Remove" in the question.
    Confirm,
}

/// The press `press`.
pub(in crate::model::shell) fn press(shell: &Shell, press: RemovalPress) -> Step {
    match press {
        RemovalPress::Ask(place) => ask(shell, place),
        RemovalPress::Keep => keep(shell),
        RemovalPress::Confirm => confirm(shell),
    }
}

/// "Remove" on the row at `place`: the question opens, about the node of that
/// row. Refused while the node of the account is not known.
fn ask(shell: &Shell, place: NodePlace) -> Step {
    require_page(shell, Page::Nodes)?;
    let page = &shell.nodes;
    if page.dialog.is_some() || page.change.is_some() || !page.can_remove() {
        return Err(Refusal::Unexpected);
    }
    let node = page
        .others()
        .find_map(|(at, node)| (at == place).then(|| node.clone()))
        .ok_or(Refusal::Unexpected)?;
    let mut next = shell.clone();
    next.nodes.dialog = Some(Box::new(Question::Remove(RemoveNode {
        node,
        removing: None,
    })));
    next.nodes.news = News::None;
    Ok((next, ShellEffect::None))
}

/// "Keep the node", the cross, the backdrop or Escape: the question closes and
/// nothing changes. Refused while the node is being removed.
fn keep(shell: &Shell) -> Step {
    if open_removal(shell)?.removing.is_some() {
        return Err(Refusal::Busy);
    }
    let mut next = shell.clone();
    next.nodes.dialog = None;
    Ok((next, ShellEffect::None))
}

/// "Remove" in the question: the node that was shown is the one that goes.
fn confirm(shell: &Shell) -> Step {
    let question = open_removal(shell)?;
    if question.removing.is_some() {
        return Err(Refusal::Busy);
    }
    let node = question.node.clone();
    let mut next = shell.clone();
    let op = next.take_op();
    next.nodes.dialog = Some(Box::new(Question::Remove(RemoveNode {
        node: node.clone(),
        removing: Some(op),
    })));
    Ok((next, ShellEffect::RemoveNode { op, node }))
}

/// The answer of `remove_node` of the operation `op`: the question closes and
/// the page says how it went. `listed` are the nodes the settings file names
/// after it.
pub(in crate::model::shell) fn removed(
    shell: &Shell,
    op: Op,
    answer: Result<(), NotRemoved>,
    listed: Option<Vec<SavedNode>>,
) -> Step {
    let question = open_removal(shell)?;
    if question.removing != Some(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.nodes.dialog = None;
    next.nodes.news = match answer {
        Ok(()) => News::Removed(question.node.clone()),
        Err(why) => News::NotRemoved(why),
    };
    next.now_listed(listed);
    Ok((next, ShellEffect::None))
}

/// The question about a removal, when it is open.
fn open_removal(shell: &Shell) -> Result<&RemoveNode, Refusal> {
    require_page(shell, Page::Nodes)?;
    match shell.nodes.dialog.as_deref() {
        Some(Question::Remove(open)) => Ok(open),
        Some(Question::UseNew(_)) | None => Err(Refusal::Unexpected),
    }
}
