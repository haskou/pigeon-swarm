// SPDX-License-Identifier: AGPL-3.0-only
//! Whether another node answers at the address of the own saved node: the one
//! state behind the banner of every screen, and the way from the banner to the
//! Nodes page.
//!
//! The chat runtime reports it, and each report names the node it is about.
//! The runtime stays on the node it opened with until the next unlock, so once
//! the shell knows that another node is the saved one, a
//! report about the earlier one is refused.
//! Nothing here changes the saved node: only the Nodes page does.

use super::{KeepPage, Page, Refusal, Shell, ShellEffect, Step, nodes, settings};
use crate::port::chat::NodeAnswer;
use crate::port::first_run::NodeAddress;

/// What the shell knows of the node that answers for the own node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnNode {
    /// The saved node, once this shell knows it: the account named it on the
    /// Nodes page, or the person saved it there. Until then it is the node the
    /// runtime reports.
    saved: Option<NodeAddress>,
    /// The saved node another node answers for. In a box: there seldom is one.
    replaced: Option<Box<Replaced>>,
}

/// A saved node whose address another node answers at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Replaced {
    /// The saved node: its address holds the saved id.
    node: NodeAddress,
    /// Its name and port, for the banner.
    name_and_port: String,
}

impl OwnNode {
    /// Nothing is known yet: no banner.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            saved: None,
            replaced: None,
        }
    }

    /// The name and port the banner names, while another node answers there.
    #[must_use]
    pub fn banner(&self) -> Option<&str> {
        self.replaced
            .as_ref()
            .map(|replaced| replaced.name_and_port.as_str())
    }

    /// Whether `node` can be the saved node: it has the id of the saved one, or
    /// the shell does not know which one is saved.
    pub(super) fn may_be(&self, node: &NodeAddress) -> bool {
        self.saved
            .as_ref()
            .is_none_or(|saved| saved.same_node(node))
    }

    /// The node `node` answered and proved its saved id.
    pub(super) fn answered(&mut self, node: &NodeAddress) {
        if self
            .replaced
            .as_ref()
            .is_some_and(|replaced| replaced.node == *node)
        {
            self.replaced = None;
        }
    }

    /// The account names `node` as the saved one: a banner about another node
    /// goes.
    pub(super) fn named(&mut self, node: &NodeAddress) {
        self.saved = Some(node.clone());
        if self
            .replaced
            .as_ref()
            .is_some_and(|replaced| replaced.node != *node)
        {
            self.replaced = None;
        }
    }

    /// The person saved `node`, a node that just proved its id.
    pub(super) fn saved(&mut self, node: &NodeAddress) {
        self.saved = Some(node.clone());
        self.replaced = None;
    }
}

impl Default for OwnNode {
    fn default() -> Self {
        Self::new()
    }
}

/// The runtime reports which node answered at the address of `node`. A report
/// about a node that is no longer the saved one is refused.
pub(super) fn reported(
    shell: &Shell,
    node: NodeAddress,
    name_and_port: String,
    answer: NodeAnswer,
) -> Step {
    if shell
        .own_node
        .saved
        .as_ref()
        .is_some_and(|saved| *saved != node)
    {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    match answer {
        NodeAnswer::Itself => next.own_node.answered(&node),
        NodeAnswer::Another => {
            next.own_node.replaced = Some(Box::new(Replaced {
                node,
                name_and_port,
            }));
        }
    }
    Ok((next, ShellEffect::None))
}

/// "Nodes" on the banner: the Nodes page opens, over the chats or in the
/// settings that are open. Refused while a dialog is open.
pub(super) fn to_nodes(shell: &Shell) -> Step {
    shell.no_dialog()?;
    if shell.settings.is_some() {
        return settings::show(shell, Page::Nodes);
    }
    let mut next = shell.clone();
    next.settings = Some(KeepPage::unread(Page::Nodes));
    Ok(nodes::open(&next))
}
