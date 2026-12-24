// SPDX-License-Identifier: AGPL-3.0-only
//! The Nodes page of the settings: the entry node of the account, checked once
//! when the page opens, and the way to use another node.
//!
//! The page reuses the node form of the first run ([`NodeForm`]): the node is
//! typed as a name and port, or pasted as a long address, reached, shown with
//! the id its handshake proved, and saved only when the person chooses it. The
//! first difference is the node that answers for the saved name with another id
//! than the one that was saved: it is shown beside the saved one, and the
//! person may use it only after saying that the owner told them the id
//! changed. The node that is then saved is the one that was shown, never
//! whatever answers next.
//!
//! The other difference is the list of the other nodes that the settings file
//! names. Each can be removed, after a question, while the node of the account
//! is known. That one cannot be removed, whatever the file says. A node that is
//! off the list is no longer asked at the next start.
//!
//! The entry node is the one the encrypted profile of the account keeps: the
//! chat runtime reads it. A save writes the settings file and then the account,
//! and the open session stays on its node until the next unlock. Nothing here
//! stores an id: a saved node is the one a
//! [`ReachedNode`] of the backend names. What the page learns of the saved node
//! also goes to the banner that says another node answered ([`super::OwnNode`]).

mod account;
mod removal;

pub(super) use account::{asked as account_asked, press as press_without, use_node};
pub use removal::{RemovalPress, RemoveNode};
pub(super) use removal::{press as press_removal, removed};

use super::settings::require_page;
use super::{Op, Page, Refusal, Shell, ShellEffect, Step};
use crate::model::account_at::Without;
use crate::model::first_run::node::FormWork;
use crate::model::first_run::{self, NodeForm, NodeFormEvent, NodePhase};
use crate::model::node_copy::NodeBox;
use crate::model::settings::MAX_NODE_ADDRESSES;
use crate::port::first_run::{
    DifferentNode, NodeEntry, NodeId, NodeRefusal, NotRemoved, ReachedNode, SavedNode,
};

/// What the Nodes page shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodesPage {
    /// The entry node of the account.
    pub entry: Entry,
    /// The nodes the settings file lists, in its order, the one of the account
    /// among them when it does. Empty until the node of the account was read.
    pub listed: Vec<SavedNode>,
    /// The form to use another node, when it is open over the list.
    pub change: Option<NodeForm>,
    /// The operation whose answer the form waits for.
    pub form_op: Option<Op>,
    /// What the last change came to: the list says so.
    pub news: News,
    /// The question over the page.
    pub dialog: Option<Box<Question>>,
}

/// What the page says over the list, until the next question or form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum News {
    /// Nothing.
    None,
    /// A node was saved as the entry node, and no other one is known to have been
    /// it before: the same node at a new address, or the first one.
    Saved,
    /// A node was saved in place of one with another id.
    Switched,
    /// This node was removed.
    Removed(SavedNode),
    /// The node was not removed, and the list is as it was.
    NotRemoved(NotRemoved),
}

/// A question over the page. One is open at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// "Use the new node?".
    UseNew(UseNew),
    /// "Remove this node?".
    Remove(RemoveNode),
}

/// The place of a node in the list of the other saved nodes: as many as the
/// settings file can list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePlace {
    /// The first row.
    First,
    /// The second row.
    Second,
    /// The third row.
    Third,
    /// The fourth row.
    Fourth,
}

impl NodePlace {
    /// Every place, from the first row.
    pub const ALL: [Self; MAX_NODE_ADDRESSES] =
        [Self::First, Self::Second, Self::Third, Self::Fourth];
}

/// The entry node of the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// The node of the account is read, for the operation `op`.
    Reading(Op),
    /// The account keeps no node.
    NoNode,
    /// The node of the account could not be read.
    Unreadable(NodeRefusal),
    /// The node the account keeps, and what asking it found.
    Saved {
        /// The node, with the id it was saved with.
        node: SavedNode,
        /// What asking it found.
        check: Check,
    },
}

/// What asking the entry node found. The ask is made once, when the page
/// opens, and again only when the page is opened again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// The node is asked, for the operation `op`.
    Checking(Op),
    /// The node answered with the id that was saved.
    Answered,
    /// A node answered with another id than the one that was saved. Nothing
    /// was changed; the person chooses.
    Different(DifferentNode),
    /// The node was not reached, or refused. The reason is told apart.
    NotAnswering(NodeRefusal),
}

/// The question "Use the new node?" over the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseNew {
    /// The node that answered, with the saved id it answered against.
    pub different: DifferentNode,
    /// How far the question is.
    pub step: NewStep,
    /// Why the node was not saved.
    pub problem: Option<NodeRefusal>,
}

/// How far the question about the new node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewStep {
    /// The person reads the two IDs.
    Open,
    /// The node is asked for the account, for the operation `op`.
    Asking(Op),
    /// The node does not have the account: that question takes the place of
    /// this one.
    Without(Without),
    /// The node is being saved, for the operation `op`.
    Saving(Op),
}

impl NodesPage {
    /// The page while it is not open: it shows nothing and waits for nothing.
    #[must_use]
    pub const fn closed() -> Self {
        Self {
            entry: Entry::NoNode,
            listed: Vec::new(),
            change: None,
            form_op: None,
            news: News::None,
            dialog: None,
        }
    }

    /// The other saved nodes, each at its place: those the settings file lists
    /// but the one with the whole address, id included, of the node of the
    /// account. While that node is not known, all of them.
    pub fn others(&self) -> impl Iterator<Item = (NodePlace, &SavedNode)> {
        let own = self.own();
        NodePlace::ALL.into_iter().zip(
            self.listed
                .iter()
                .filter(move |node| own.is_none_or(|own| own.address() != node.address())),
        )
    }

    /// Whether the page offers a removal: only while the node of the account is
    /// known and the file lists another one.
    #[must_use]
    pub fn can_remove(&self) -> bool {
        self.own().is_some() && self.others().next().is_some()
    }

    /// The node of the account, when it is known.
    const fn own(&self) -> Option<&SavedNode> {
        match &self.entry {
            Entry::Saved { node, .. } => Some(node),
            Entry::Reading(_) | Entry::NoNode | Entry::Unreadable(_) => None,
        }
    }

    /// Whether `node` is another node than the one the account keeps: messages can
    /// then keep going to that one. The id decides, so the same node at a new
    /// address is no other one. While no node of the account is known there is
    /// none to speak of.
    #[must_use]
    pub fn switches_to(&self, node: &ReachedNode) -> bool {
        self.own().is_some_and(|own| own.id() != node.id())
    }

    /// The question about the new node, when it is open.
    fn use_new(&self) -> Option<&UseNew> {
        match self.dialog.as_deref() {
            Some(Question::UseNew(open)) => Some(open),
            Some(Question::Remove(_)) | None => None,
        }
    }

    /// The two nodes of the question about the new one, while it draws their IDs.
    fn ids_in_question(&self) -> Option<&DifferentNode> {
        let open = self.use_new()?;
        self.without().is_none().then_some(&open.different)
    }

    /// The whole ID the box `place` shows now, or `None` when the page does not
    /// draw that box. The form hides the list; the question lies over it.
    pub(super) fn id_in(&self, place: NodeBox) -> Option<&NodeId> {
        match place {
            NodeBox::Reached => self.change.as_ref().and_then(NodeForm::id_to_compare),
            NodeBox::Saved => self.two_ids().map(|(saved, _)| saved),
            NodeBox::Answered => self.two_ids().map(|(_, answered)| answered),
            NodeBox::QuestionSaved => self.ids_in_question().map(DifferentNode::named),
            NodeBox::QuestionNew => self.ids_in_question().map(DifferentNode::answered),
        }
    }

    /// The saved ID and the ID that answered, when the list shows both whole.
    fn two_ids(&self) -> Option<(&NodeId, &NodeId)> {
        match (&self.change, &self.entry) {
            (
                None,
                Entry::Saved {
                    node,
                    check: Check::Different(different),
                },
            ) => Some((node.id(), different.answered())),
            (_, Entry::Reading(_) | Entry::NoNode | Entry::Unreadable(_) | Entry::Saved { .. }) => {
                None
            }
        }
    }

    /// The page as it opens: the node of the account is read for `op`.
    const fn opening(op: Op) -> Self {
        Self {
            entry: Entry::Reading(op),
            listed: Vec::new(),
            change: None,
            form_op: None,
            news: News::None,
            dialog: None,
        }
    }
}

/// The page of nodes opens, from the menu: the node of the account is read.
pub(super) fn open(shell: &Shell) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let op = next.take_op();
    next.nodes = NodesPage::opening(op);
    (next, ShellEffect::ReadNode { op })
}

/// The answer of `kept_node` of the operation `op`: the entry node, and the
/// first ask of it. `listed` are the nodes the settings file names.
pub(super) fn read(
    shell: &Shell,
    op: Op,
    answer: Result<Option<SavedNode>, NodeRefusal>,
    listed: Option<Vec<SavedNode>>,
) -> Step {
    require_page(shell, Page::Nodes)?;
    if shell.nodes.entry != Entry::Reading(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.now_listed(listed);
    let effect = match answer {
        Ok(Some(node)) => {
            let probe = next.take_op();
            let ask = ShellEffect::ProbeNode {
                op: probe,
                node: node.clone(),
            };
            next.own_node.named(node.address());
            next.nodes.entry = Entry::Saved {
                node,
                check: Check::Checking(probe),
            };
            ask
        }
        Ok(None) => {
            next.nodes.entry = Entry::NoNode;
            ShellEffect::None
        }
        Err(refusal) => {
            next.nodes.entry = Entry::Unreadable(refusal);
            ShellEffect::None
        }
    };
    Ok((next, effect))
}

/// The answer of `reach_node` for the saved entry node, of the operation `op`.
/// The node was asked with the id it was saved with, so another id is told
/// apart from a node that did not answer.
pub(super) fn probed(shell: &Shell, op: Op, answer: Result<ReachedNode, NodeRefusal>) -> Step {
    require_page(shell, Page::Nodes)?;
    let Entry::Saved { node, check } = &shell.nodes.entry else {
        return Err(Refusal::Unexpected);
    };
    if *check != Check::Checking(op) {
        return Err(Refusal::Unexpected);
    }
    let check = match answer {
        Ok(_) => Check::Answered,
        Err(NodeRefusal::DifferentNode(different)) => Check::Different(different),
        Err(refusal) => Check::NotAnswering(refusal),
    };
    let mut next = shell.clone();
    if check == Check::Answered {
        next.own_node.answered(node.address());
    }
    next.nodes.entry = Entry::Saved {
        node: node.clone(),
        check,
    };
    Ok((next, ShellEffect::None))
}

/// "Use another node as entry": the form opens with an empty field.
pub(super) fn change(shell: &Shell) -> Step {
    require_page(shell, Page::Nodes)?;
    if shell.nodes.change.is_some() || shell.nodes.dialog.is_some() {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.nodes.change = Some(NodeForm::empty());
    next.nodes.news = News::None;
    Ok((next, ShellEffect::None))
}

/// "Back" or "Cancel" on the form: the list is shown again. Refused while the
/// backend checks or saves the node. While the node is only asked for the
/// account nothing was written, so it is no reason to wait.
pub(super) fn leave(shell: &Shell) -> Step {
    require_page(shell, Page::Nodes)?;
    let Some(form) = &shell.nodes.change else {
        return Err(Refusal::Unexpected);
    };
    if matches!(form.phase, NodePhase::Checking | NodePhase::Saving(_)) {
        return Err(Refusal::Busy);
    }
    if form.without().is_some() {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.nodes.change = None;
    next.nodes.form_op = None;
    Ok((next, ShellEffect::None))
}

/// The form is submitted with the typed node.
pub(super) fn submit(shell: &Shell, entry: NodeEntry) -> Step {
    on_form(shell, NodeFormEvent::Submitted(entry))
}

/// The answer of `reach_node` of the operation `op` for the form.
pub(super) fn reached(shell: &Shell, op: Op, answer: Result<ReachedNode, NodeRefusal>) -> Step {
    require_op(shell, op)?;
    on_form(shell, NodeFormEvent::Reached(answer))
}

/// The answer of `save_node` of the operation `op` for the form. `listed` are
/// the nodes the settings file names after it.
pub(super) fn saved(
    shell: &Shell,
    op: Op,
    answer: Result<(), NodeRefusal>,
    listed: Option<Vec<SavedNode>>,
) -> Step {
    let (mut next, effect) = if shell.nodes.use_new().is_some() {
        dialog_saved(shell, op, answer)?
    } else {
        require_op(shell, op)?;
        on_form(shell, NodeFormEvent::Saved(answer))?
    };
    next.now_listed(listed);
    Ok((next, effect))
}

/// One event of the form, and the effect it asks for.
fn on_form(shell: &Shell, event: NodeFormEvent) -> Step {
    require_page(shell, Page::Nodes)?;
    let form = shell.nodes.change.as_ref().ok_or(Refusal::Unexpected)?;
    let (form, work) = form.on(event).map_err(form_refusal)?;
    Ok(worked(shell, form, work))
}

/// Why the form took no event, as the shell says it.
const fn form_refusal(refusal: first_run::Refusal) -> Refusal {
    match refusal {
        first_run::Refusal::Busy => Refusal::Busy,
        first_run::Refusal::WrongStage
        | first_run::Refusal::Unexpected
        | first_run::Refusal::NotAcknowledged
        | first_run::Refusal::NotBuilt(_) => Refusal::Unexpected,
    }
}

/// The page after its form came to `form` and asks for `work`.
fn worked(shell: &Shell, form: NodeForm, work: FormWork) -> (Shell, ShellEffect) {
    let mut next = shell.clone();
    let effect = match work {
        FormWork::Nothing => {
            next.nodes.change = Some(form);
            ShellEffect::None
        }
        FormWork::Check(entry) => {
            let op = next.take_op();
            next.nodes.change = Some(form);
            next.nodes.form_op = Some(op);
            let kept = match &next.nodes.entry {
                Entry::Saved { node, .. } => Some(node.clone()),
                Entry::Reading(_) | Entry::NoNode | Entry::Unreadable(_) => None,
            };
            ShellEffect::ReachNode { op, entry, kept }
        }
        FormWork::Save(node) => {
            let op = next.take_op();
            next.nodes.change = Some(form);
            next.nodes.form_op = Some(op);
            ShellEffect::SaveNode { op, node }
        }
        FormWork::Accepted(node) => {
            next.nodes.change = None;
            next.nodes.form_op = None;
            next.now_saved(&node);
            ShellEffect::None
        }
    };
    (next, effect)
}

/// "Use the new node" on the node that answered with another id: the question
/// opens, with the box not ticked.
pub(super) fn ask_new(shell: &Shell) -> Step {
    require_page(shell, Page::Nodes)?;
    let Entry::Saved {
        check: Check::Different(different),
        ..
    } = &shell.nodes.entry
    else {
        return Err(Refusal::Unexpected);
    };
    if shell.nodes.dialog.is_some() || shell.nodes.change.is_some() {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    next.nodes.dialog = Some(Box::new(Question::UseNew(UseNew {
        different: different.clone(),
        step: NewStep::Open,
        problem: None,
    })));
    next.nodes.news = News::None;
    Ok((next, ShellEffect::None))
}

/// "Keep the saved ID", the cross, the backdrop or Escape: the question closes
/// and nothing changes, also while the node is asked for the account. Refused
/// while the node is being saved.
pub(super) fn keep_saved(shell: &Shell) -> Step {
    let dialog = open_dialog(shell)?;
    if matches!(dialog.step, NewStep::Saving(_)) {
        return Err(Refusal::Busy);
    }
    let mut next = shell.clone();
    next.nodes.dialog = None;
    Ok((next, ShellEffect::None))
}

/// "Use the new node" in the question. `ticked` says whether the person ticked
/// the box that says the owner told them the new id: without it nothing is
/// saved. The node that was shown is asked for the account, and it is the one
/// that is saved.
pub(super) fn confirm_new(shell: &Shell, ticked: bool) -> Step {
    let dialog = open_dialog(shell)?;
    match dialog.step {
        NewStep::Asking(_) | NewStep::Saving(_) => Err(Refusal::Busy),
        NewStep::Open if ticked => Ok(account::ask_the_new_one(shell, dialog)),
        NewStep::Open | NewStep::Without(_) => Err(Refusal::Unexpected),
    }
}

/// The answer of `save_node` for the question.
fn dialog_saved(shell: &Shell, op: Op, answer: Result<(), NodeRefusal>) -> Step {
    let dialog = open_dialog(shell)?;
    if dialog.step != NewStep::Saving(op) {
        return Err(Refusal::Unexpected);
    }
    let mut next = shell.clone();
    match answer {
        Ok(()) => {
            next.nodes.dialog = None;
            next.now_saved(dialog.different.answered_node());
        }
        Err(refusal) => {
            next = account::at(shell, dialog, NewStep::Open, Some(refusal));
        }
    }
    Ok((next, ShellEffect::None))
}

impl Shell {
    /// `node` was saved as the entry node: the list shows it and says so, and
    /// no banner is left about the node before it.
    fn now_saved(&mut self, node: &ReachedNode) {
        self.nodes.news = if self.nodes.switches_to(node) {
            News::Switched
        } else {
            News::Saved
        };
        self.nodes.entry = Entry::Saved {
            node: saved_of(node),
            check: Check::Answered,
        };
        self.own_node.saved(node.address());
    }

    /// The settings file lists `listed` now. A file that could not be read
    /// (`None`) says nothing: the page keeps the list it has.
    fn now_listed(&mut self, listed: Option<Vec<SavedNode>>) {
        if let Some(listed) = listed {
            self.nodes.listed = listed;
        }
    }
}

/// The node as the account keeps it after `node` was saved.
fn saved_of(node: &ReachedNode) -> SavedNode {
    SavedNode::new(
        node.address().clone(),
        node.name_and_port().to_owned(),
        node.id().clone(),
    )
}

/// The question about the new node, when it is open.
fn open_dialog(shell: &Shell) -> Result<&UseNew, Refusal> {
    require_page(shell, Page::Nodes)?;
    shell.nodes.use_new().ok_or(Refusal::Unexpected)
}

/// Whether `op` is the operation the form waits for.
fn require_op(shell: &Shell, op: Op) -> Result<(), Refusal> {
    if shell.nodes.form_op == Some(op) {
        Ok(())
    } else {
        Err(Refusal::Unexpected)
    }
}
